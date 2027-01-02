#![allow(
    clippy::disallowed_methods,
    reason = "integration gate runs local POSIX sh service actuator, real Node/Python gwr-two-branch fixtures, and Unix-socket HTTP transport"
)]
//! Wave 1 Exit Gate (`Slice W1-E`):
//! 1. Multi-context isolation + SIGKILL crash/restart durability across identical principal,
//!    `IntentKey`, `plan_id`, broker destination (`github.com`), and service slot (`web`),
//!    including `> 2.5 KiB` spilled producer output hydration and ACP cross-context refusal.
//! 2. GWR-1 golden service lifecycle over real `evals/fixtures/gwr-two-branch/` scripts
//!    (`bundler.mjs`, `esm-verify.mjs`, `backend.py`): Generation A healthy, all-200
//!    missing-export semantic failure with `fault_signature` + `CausalLineage` + redacted
//!    flight-recorder `EvidenceRef`, golden Generation A -> B replacement with interrupted
//!    launch replay and delayed stale `stop`, and foreign-port `SW_SERVICE_PORT_CONFLICT`
//!    with zero signals to foreign listeners.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_compute::{
    Allocation, Clock, Constraints, CoverageScope, ExecChunk, ExecSession, Executor, Factory,
    Instance, Inventory, InventoryPage, InventoryQuery, Isolation, LifecycleAction, LookupContext,
    MachineState, ManualClock, OperationContext, PageCoverage, Persistence, Platform,
    ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId, RunReply, RunRequest,
    Verb,
};
use sw_conditions::{Holds, READY_V1};
use sw_core::driver::{self, Open, Started};
use sw_core::{Composer, CoreError, Daemon, DriverConfig};
use sw_family_access::{Answer, Ask, SW_CONTEXT_BOUNDARY_VIOLATION};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, CausalLineage, ContextId, CoverageStatus, Cursor,
    Disposition, Effect, EffectCall, EffectError, EffectFuture, Execute, FlightEvent,
    FlightRecorder, Intent, IntentKey, KernelConfig, Observation, OperationId, OperationState,
    Principal, ProviderClass, Receipt, RngIds, SchemaDoc, TerminalKind, ViewRequest,
    fault_signature,
};
use sw_names as names;
use sw_transport::{CONTEXT_HEADER, Owner, Transport, app};
use swd::readiness::Running;
use swd::serve::{Extras, Paths, compose_offline};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;

const PLAN_SCHEMA_VERSION: &str = concat!("sw.plan", ".v1");
const TEST_SETUP_CAP: &str = concat!("test.w1-setup", ".v1");

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"w1-gate"}"#).expect("digest"),
    }
}

fn build_intent_body(
    daemon: &Daemon,
    principal: &str,
    capability: &str,
    key: &str,
    arguments: Value,
) -> Value {
    let cap = CapabilityName::new(capability).expect("valid cap");
    let schema = daemon.schema_digest(&cap).expect("schema digest");
    let digest = sw_digest::digest::<sw_digest::Payload>(&arguments.to_string()).expect("digest");
    json!({
        "contract_version": sw_contract::CONTRACT_VERSION,
        "key": key,
        "capability": capability,
        "schema": schema,
        "authority": daemon.info().id.to_string(),
        "principal": principal,
        "arguments": arguments,
        "payload_digest": digest.to_string(),
    })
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

async fn wait_http_settled(socket: &Path, context: &str, op_id: &str) -> Value {
    for _ in 0..50_000 {
        let (status, op) = http(
            socket,
            "GET",
            &format!("/v1/operations/{op_id}"),
            &[(CONTEXT_HEADER, context)],
            None,
        )
        .await;
        if status == 200 {
            let state = op["state"].as_str().unwrap_or_default();
            if matches!(
                state,
                "succeeded" | "failed" | "faulted" | "cancelled" | "outcome_unknown"
            ) {
                return op;
            }
        }
        tokio::task::yield_now().await;
    }
    panic!("operation {op_id} in context {context} never settled");
}

// ---------------------------------------------------------------------------
// Test 1: Multi-Context + SIGKILL Crash/Restart + Spilled Output Hydration
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct NonReplayableSetup {
    personal_runs: Arc<AtomicUsize>,
    acme_runs: Arc<AtomicUsize>,
}

impl Execute for NonReplayableSetup {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let ctx = call.context.as_str().to_owned();
        let count = match ctx.as_str() {
            "personal" => self.personal_runs.fetch_add(1, Ordering::SeqCst) + 1,
            "acme" => self.acme_runs.fetch_add(1, Ordering::SeqCst) + 1,
            other => panic!("unexpected context for setup step: {other}"),
        };
        let port = if ctx == "personal" { 41_101 } else { 41_202 };
        let marker = format!("marker-{ctx}-run-{count}");
        let request_id = format!("req-{ctx}-web");
        // > 2.5 KiB JSON payload to exercise kernel whole-output artifact spilling + hydration.
        let padding = "z".repeat(3_000);
        let mut output = Map::new();
        output.insert("context".into(), json!(ctx));
        output.insert("port".into(), json!(port));
        output.insert("marker".into(), json!(marker));
        output.insert("request_id".into(), json!(request_id));
        output.insert("padding".into(), json!(padding));
        let receipt_bytes = Value::Object(output.clone()).to_string().len();
        assert!(
            receipt_bytes > 2_500,
            "setup receipt must exceed 2.5 KiB, got {receipt_bytes}"
        );
        Box::pin(async move {
            Ok(Receipt {
                provider: "w1-test".into(),
                native: json!({"context": ctx, "run": count}),
                output,
                summary: format!("Non-replayable setup for {ctx} (#{count})."),
                resource_generation: None,
            })
        })
    }
}

type EnsuredSlots = BTreeMap<String, (String, Option<Value>)>;

#[derive(Debug)]
struct GatedServiceCompute {
    channels_root: PathBuf,
    block_ensure: Arc<AtomicBool>,
    ensure_entered: Arc<AtomicUsize>,
    ensure_entered_notify: Arc<Notify>,
    ensure_release: Arc<Notify>,
    ensure_calls: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    ensured_slots: Arc<Mutex<EnsuredSlots>>,
    inspect_calls: Arc<AtomicUsize>,
}

impl Inventory for GatedServiceCompute {
    fn observe<'a>(
        &'a self,
        _query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        let channels_root = self.channels_root.clone();
        Box::pin(async move {
            let mk = |name: &str, ctx: Option<&str>| {
                let mut metadata = BTreeMap::new();
                let mut channel = None;
                if let Some(c) = ctx {
                    metadata.insert("sw.context".into(), c.to_owned());
                    channel = Some(channels_root.join(name).display().to_string());
                }
                Resource {
                    id: ResourceId(format!("res_{name}")),
                    name: name.to_owned(),
                    external_id: None,
                    state: MachineState::Running,
                    generation: ResourceGeneration(1),
                    platform: Platform {
                        os: "linux".into(),
                        arch: "amd64".into(),
                    },
                    memory_mib: Some(4096),
                    actions: LifecycleAction::both(),
                    idle_since: None,
                    provenance: None,
                    channel,
                    address: None,
                    metadata,
                }
            };
            Ok(InventoryPage {
                resources: vec![
                    mk("dev-1", None),
                    mk("p-vm", Some("personal")),
                    mk("a-vm", Some("acme")),
                ],
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                etag: None,
                not_modified: false,
            })
        })
    }
}

impl Executor for GatedServiceCompute {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let action = request
            .env
            .get("SOMEWHERE_SVC_ACTION")
            .cloned()
            .unwrap_or_default();
        let slot = request
            .env
            .get("SOMEWHERE_SVC_SLOT")
            .cloned()
            .unwrap_or_default();
        let req_id = request
            .env
            .get("SOMEWHERE_SVC_REQUEST_ID")
            .cloned()
            .unwrap_or_else(|| "req-none".into());
        let lkey = request
            .env
            .get("SOMEWHERE_SVC_LAUNCH_KEY")
            .cloned()
            .unwrap_or_else(|| "lk-none".into());
        let fence: u64 = request
            .env
            .get("SOMEWHERE_SVC_FENCE")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let new_inv = request
            .env
            .get("SOMEWHERE_SVC_NEW_INVOCATION_ID")
            .cloned()
            .unwrap_or_else(|| "inv-1".into());
        let ready_argv_val = request
            .env
            .get("SOMEWHERE_SVC_READY_ARGV_JSON")
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
        let env = request.env.clone();
        let block_ensure = self.block_ensure.clone();
        let ensure_entered = self.ensure_entered.clone();
        let ensure_entered_notify = self.ensure_entered_notify.clone();
        let ensure_release = self.ensure_release.clone();
        let ensure_calls = self.ensure_calls.clone();
        let ensured_slots = self.ensured_slots.clone();
        let inspect_calls = self.inspect_calls.clone();

        Box::pin(async move {
            let stdout = match action.as_str() {
                "inspect" => {
                    inspect_calls.fetch_add(1, Ordering::SeqCst);
                    let existing = ensured_slots
                        .lock()
                        .expect("ensured_slots lock")
                        .get(&slot)
                        .cloned();
                    if let Some((inv, ready_argv)) = existing {
                        let mut payload = json!({
                            "ok": true,
                            "state": "running",
                            "alive": true,
                            "invocation_id": inv,
                            "boot_id": "boot-w1",
                            "supervision_backend": "setsid",
                            "capabilities": {
                                "offline_boot": false,
                                "memory_ceiling": false,
                                "auto_restart": false
                            }
                        });
                        if let Some(ra) = ready_argv {
                            payload["ready_argv"] = ra;
                        }
                        payload.to_string()
                    } else {
                        json!({
                            "ok": true,
                            "state": "absent",
                            "alive": false,
                            "boot_id": "boot-w1",
                            "supervision_backend": "setsid",
                            "capabilities": {
                                "offline_boot": false,
                                "memory_ceiling": false,
                                "auto_restart": false
                            }
                        })
                        .to_string()
                    }
                }
                "ensure" => {
                    if block_ensure.load(Ordering::SeqCst) {
                        ensure_entered.fetch_add(1, Ordering::SeqCst);
                        ensure_entered_notify.notify_waiters();
                        ensure_release.notified().await;
                    }
                    ensure_calls
                        .lock()
                        .expect("ensure_calls lock")
                        .push(env.clone());
                    ensured_slots
                        .lock()
                        .expect("ensured_slots lock")
                        .insert(slot.clone(), (new_inv.clone(), ready_argv_val));
                    let marker = env
                        .get("SETUP_MARKER")
                        .cloned()
                        .unwrap_or_else(|| "missing".into());
                    let pid = if marker.contains("personal") {
                        20_101
                    } else {
                        20_202
                    };
                    json!({
                        "ok": true,
                        "action": "started",
                        "alive": true,
                        "invocation_id": new_inv,
                        "launch_key": lkey,
                        "request_id": req_id,
                        "boot_id": "boot-w1",
                        "fence": fence,
                        "pid": pid,
                        "pgid": pid,
                        "start_time": "1000",
                        "supervision_backend": "setsid",
                        "capabilities": {
                            "offline_boot": false,
                            "memory_ceiling": false,
                            "auto_restart": false
                        },
                        "slot": slot,
                    })
                    .to_string()
                }
                _ => json!({"ok": true, "status": "ready"}).to_string(),
            };
            Ok(RunReply::Ran(ExecSession::replay([
                ExecChunk::Stdout(stdout.into_bytes()),
                ExecChunk::Stderr(Vec::new()),
                ExecChunk::Exit(0),
            ])))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "local".into(),
                    native: json!({}),
                },
            })
        })
    }
}

struct MultiContextExtras {
    compute: Arc<GatedServiceCompute>,
    personal_setup_runs: Arc<AtomicUsize>,
    acme_setup_runs: Arc<AtomicUsize>,
}

impl Extras for MultiContextExtras {
    fn command(&self) -> &'static str {
        "forged"
    }

    fn kinds(&self) -> Result<Vec<Factory>, swd::SwdError> {
        let compute = self.compute.clone();
        Ok(vec![Factory {
            kind: ProviderKind::new("local").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#)
                .expect("schema"),
            verbs: BTreeSet::from([Verb::Inventory, Verb::Run]),
            class: ProviderClass::EvidenceOnly,
            constraints: Constraints {
                architectures: vec!["amd64".into()],
                isolation: Isolation::Container,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Enroll,
                hosts: Vec::new(),
                channel: true,
            },
            build: Arc::new(move |factory, config, _deps| {
                let mut inst = Instance::new(config.id.clone(), factory);
                inst.inventory = Some(compute.clone());
                inst.executor = Some(compute.clone());
                Ok(inst)
            }),
        }])
    }

    fn register(&self, composer: &mut Composer) -> Result<(), swd::SwdError> {
        composer.adapter("w1-test");
        let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(TEST_SETUP_CAP).expect("cap"),
            any.clone(),
            any,
            Effect::NonReplayable(Arc::new(NonReplayableSetup {
                personal_runs: self.personal_setup_runs.clone(),
                acme_runs: self.acme_setup_runs.clone(),
            })),
            "w1-test",
        ));
        Ok(())
    }

    fn observe_accounts_at_start(&self) -> bool {
        crate::support::offline().observe_accounts_at_start()
    }

    fn follow_aws_session(&self, configured: bool) -> bool {
        crate::support::offline().follow_aws_session(configured)
    }

    fn follow_vpn(&self, configured: bool) -> bool {
        crate::support::offline().follow_vpn(configured)
    }

    fn follow_mirrors(&self) -> bool {
        crate::support::offline().follow_mirrors()
    }

    fn serve_web_proxy(&self) -> bool {
        false
    }

    fn vpn_family(&self) -> bool {
        false
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_contexts_with_identical_principal_keys_broker_dest_and_service_survive_crash_with_zero_crosstalk()
 {
    // Short /tmp root so Unix socket paths stay well under 100 bytes.
    let dir = tempfile::Builder::new()
        .prefix("fgw1-")
        .tempdir_in("/tmp")
        .expect("short /tmp dir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let home = dir.path().join("h");
    let config_dir = home.join(".config").join("somewhere");
    let state_dir = home.join(".local").join("state").join("somewhere");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");

    let config_path = config_dir.join("forge.yaml");
    std::fs::write(
        &config_path,
        r#"
default_context: personal
fleet:
  local_name: w1-gate
instances:
  - id: local
    kind: local
contexts:
  personal:
    accounts_namespace: personal
    vpn:
      mode: none
    providers:
      - local
    destinations:
      - github.com
  acme:
    accounts_namespace: acme
    vpn:
      mode: none
    providers:
      - local
    destinations:
      - github.com
"#,
    )
    .expect("write forge.yaml");

    std::fs::write(
        config_dir.join("access.yaml"),
        r#"
destinations:
  - name: github.com
    base: https://api.github.com
    account: GITHUB_TOKEN
    credential: bearer
    methods: [GET, POST]
    paths: [/]
"#,
    )
    .expect("write access.yaml");

    // Distinct per-context tokens with NO unscoped GITHUB_TOKEN fallback.
    std::fs::write(
        config_dir.join("secrets.env"),
        "SOMEWHERE_CTX_PERSONAL_GITHUB_TOKEN=gh_personal_tok_A\nSOMEWHERE_CTX_ACME_GITHUB_TOKEN=gh_acme_tok_B\n",
    )
    .expect("write secrets.env");

    let socket = dir.path().join("api.sock");
    assert!(
        socket.as_os_str().len() < 100,
        "socket path must stay < 100 bytes: {}",
        socket.display()
    );
    let store = state_dir.join("swd.db");
    let paths = Paths {
        home: home.clone(),
        socket: socket.clone(),
        store: store.clone(),
        state: state_dir.clone(),
        config: config_path.clone(),
        control: None,
    };
    let config = swd::config::load(&config_path).expect("load config");

    let personal_setup_runs = Arc::new(AtomicUsize::new(0));
    let acme_setup_runs = Arc::new(AtomicUsize::new(0));
    let block_ensure = Arc::new(AtomicBool::new(true));
    let ensure_entered = Arc::new(AtomicUsize::new(0));
    let ensure_entered_notify = Arc::new(Notify::new());
    let ensure_release = Arc::new(Notify::new());
    let ensure_calls = Arc::new(Mutex::new(Vec::new()));
    let ensured_slots = Arc::new(Mutex::new(BTreeMap::new()));
    let inspect_calls = Arc::new(AtomicUsize::new(0));

    let compute = Arc::new(GatedServiceCompute {
        channels_root: paths.state.join("access"),
        block_ensure: block_ensure.clone(),
        ensure_entered: ensure_entered.clone(),
        ensure_entered_notify: ensure_entered_notify.clone(),
        ensure_release: ensure_release.clone(),
        ensure_calls: ensure_calls.clone(),
        ensured_slots: ensured_slots.clone(),
        inspect_calls: inspect_calls.clone(),
    });
    let extras = MultiContextExtras {
        compute: compute.clone(),
        personal_setup_runs: personal_setup_runs.clone(),
        acme_setup_runs: acme_setup_runs.clone(),
    };

    let clock_manual = Arc::new(ManualClock::new(
        "2026-11-28T02:00:00Z".parse::<Timestamp>().expect("ts"),
    ));
    let clock: Arc<dyn Clock> = clock_manual.clone();

    // -----------------------------------------------------------------------
    // Epoch 1: Compose + serve HTTP over Unix socket
    // -----------------------------------------------------------------------
    let composed1 = compose_offline(
        &extras,
        &clock,
        &config,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect("compose epoch 1");
    let brokered = composed1
        .brokered
        .clone()
        .expect("brokered access composed from access.yaml");
    let access = brokered.access.clone();
    let personal_ctx: ContextId = "personal".parse().expect("personal ctx");
    let acme_ctx: ContextId = "acme".parse().expect("acme ctx");

    let started1 = driver::open(
        &composed1.composition,
        Open {
            path: &store,
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(101)),
            clock: clock_manual.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open epoch 1");

    // Populate `machines` View via real `inventory.observe.v1` and synchronize principals,
    // channels, socket epochs, and context ownership via the production `Brokered::sync_views`
    // path (zero manual `bind_principal_context` / `bind_grant_context` test hooks).
    let me1 = Principal::Daemon(started1.daemon.info().id);
    let (_, _, obs_res) = submit_and_wait(
        &started1.daemon,
        &me1,
        "obs-local-inventory",
        names::INVENTORY_OBSERVE_V1,
        json!({"instance": "local"}),
    )
    .await;
    assert_eq!(obs_res.state, TerminalKind::Succeeded, "{obs_res:?}");
    brokered.sync_views(&started1.daemon, true).await;

    let listener1 = UnixListener::bind(&socket).expect("bind unix socket 1");
    let principal = "dev@example.com";
    let router1 = app(
        Transport::new(started1.daemon.clone()),
        Owner {
            uid,
            principal: Principal::Person(principal.into()),
        },
    );
    let (stop_http1, stopped_http1) = tokio::sync::oneshot::channel::<()>();
    let http_task1 = tokio::spawn(sw_transport::serve(listener1, router1, async move {
        let _ = stopped_http1.await;
    }));

    // (a) Grant the IDENTICAL broker destination (`github.com`) with the IDENTICAL
    // principal (`dev@example.com`) and IDENTICAL IntentKey (`grant-gh`) in both Contexts.
    let grant_personal_body = build_intent_body(
        &started1.daemon,
        principal,
        names::ACCESS_GRANT_V1,
        "grant-gh",
        json!({"machine": "local/p-vm", "destination": "github.com"}),
    );
    let (st, gp_resp) = http(
        &socket,
        "POST",
        "/v1/intents",
        &[(CONTEXT_HEADER, "personal")],
        Some(&grant_personal_body),
    )
    .await;
    assert_eq!(st, 202, "personal grant: {gp_resp}");
    let gp_id = gp_resp["id"].as_str().expect("gp id").to_owned();

    let grant_acme_body = build_intent_body(
        &started1.daemon,
        principal,
        names::ACCESS_GRANT_V1,
        "grant-gh",
        json!({"machine": "local/a-vm", "destination": "github.com"}),
    );
    let (st, ga_resp) = http(
        &socket,
        "POST",
        "/v1/intents",
        &[(CONTEXT_HEADER, "acme")],
        Some(&grant_acme_body),
    )
    .await;
    assert_eq!(st, 202, "acme grant: {ga_resp}");
    let ga_id = ga_resp["id"].as_str().expect("ga id").to_owned();
    assert_ne!(gp_id, ga_id, "same IntentKey across contexts must diverge");

    let gp_done = wait_http_settled(&socket, "personal", &gp_id).await;
    assert_eq!(gp_done["state"], json!("succeeded"), "{gp_done}");
    let ga_done = wait_http_settled(&socket, "acme", &ga_id).await;
    assert_eq!(ga_done["state"], json!("succeeded"), "{ga_done}");

    // Synchronize the partitioned `access` View grants into `BrokerContextGate` via production sync!
    brokered.sync_views(&started1.daemon, false).await;

    let p_epoch = brokered
        .socket_epoch("machine:local/p-vm")
        .expect("p-vm socket epoch opened via production reconcile");
    let a_epoch = brokered
        .socket_epoch("machine:local/a-vm")
        .expect("a-vm socket epoch opened via production reconcile");

    let p_ask = Ask {
        principal: "machine:local/p-vm".into(),
        epoch: p_epoch,
        destination: "github.com".into(),
        method: "GET".into(),
        path: "/user".into(),
    };
    let a_ask = Ask {
        principal: "machine:local/a-vm".into(),
        epoch: a_epoch,
        destination: "github.com".into(),
        method: "GET".into(),
        path: "/user".into(),
    };

    // BrokerContextGate + ContextScopedSecrets + Access::decide_in_context isolate tokens cleanly.
    match brokered.decide_in_context(&personal_ctx, &p_ask).await {
        Answer::Allow {
            header: Some(header),
            ..
        } => assert_eq!(header.1, "Bearer gh_personal_tok_A"),
        other => panic!("expected personal token A, got {other:?}"),
    }
    match brokered.decide_in_context(&acme_ctx, &a_ask).await {
        Answer::Allow {
            header: Some(header),
            ..
        } => assert_eq!(header.1, "Bearer gh_acme_tok_B"),
        other => panic!("expected acme token B, got {other:?}"),
    }
    match access.decide_in_context(&personal_ctx, &p_ask).await {
        Answer::Allow {
            header: Some(header),
            ..
        } => assert_eq!(header.1, "Bearer gh_personal_tok_A"),
        other => panic!("Access::decide_in_context personal: {other:?}"),
    }
    match access.decide_in_context(&acme_ctx, &a_ask).await {
        Answer::Allow {
            header: Some(header),
            ..
        } => assert_eq!(header.1, "Bearer gh_acme_tok_B"),
        other => panic!("Access::decide_in_context acme: {other:?}"),
    }
    // Cross-context reuse refused with SW_CONTEXT_BOUNDARY_VIOLATION in both directions.
    let cross_pa = brokered.decide_in_context(&acme_ctx, &p_ask).await;
    assert!(
        matches!(&cross_pa, Answer::Refuse { reason, .. } if *reason == SW_CONTEXT_BOUNDARY_VIOLATION),
        "expected boundary violation for personal principal in acme: {cross_pa:?}"
    );
    let cross_ap = brokered.decide_in_context(&personal_ctx, &a_ask).await;
    assert!(
        matches!(&cross_ap, Answer::Refuse { reason, .. } if *reason == SW_CONTEXT_BOUNDARY_VIOLATION),
        "expected boundary violation for acme principal in personal: {cross_ap:?}"
    );

    // ACP initialize + session/new in `personal` refuses cross-context `X-Sw-Context: acme`
    // reuse with 400 SW_REQUEST_CONTEXT.
    let (st, init_resp) = http(
        &socket,
        "POST",
        "/v1/acp",
        &[(CONTEXT_HEADER, "personal")],
        Some(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})),
    )
    .await;
    assert_eq!(st, 200, "{init_resp}");
    assert!(init_resp["result"]["protocolGeneration"].is_string());

    let (st, sess_resp) = http(
        &socket,
        "POST",
        "/v1/acp",
        &[(CONTEXT_HEADER, "personal")],
        Some(&json!({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"cwd": "/repo"}})),
    )
    .await;
    assert_eq!(st, 200, "{sess_resp}");
    assert_eq!(sess_resp["result"]["context"], json!("personal"));
    let personal_session_id = sess_resp["result"]["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();

    let (st, cross_acp) = http(
        &socket,
        "POST",
        "/v1/acp",
        &[(CONTEXT_HEADER, "acme")],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": personal_session_id,
                "view": "registry"
            }
        })),
    )
    .await;
    assert_eq!(st, 400, "cross-context ACP must fail 400: {cross_acp}");
    assert_eq!(cross_acp["error"]["reason"], json!("SW_REQUEST_CONTEXT"));

    // (b) Submit IDENTICAL `plan.apply.v1` (`sw.plan.v1`) simultaneously in `personal` and `acme`
    // with IDENTICAL principal (`dev@example.com`), `IntentKey` (`"up-1"`), `plan_id`
    // (`"app-stack"`), and service slot (`"web"`).
    let plan_args = json!({
        "version": PLAN_SCHEMA_VERSION,
        "plan_id": "app-stack",
        "steps": [
            {
                "id": "setup",
                "capability": TEST_SETUP_CAP,
                "effect_class": "non_replayable",
                "after": [],
                "arguments": {}
            },
            {
                "id": "web",
                "capability": names::MACHINE_SERVICE_ENSURE_V1,
                "effect_class": "reconcilable_write",
                "after": ["setup"],
                "arguments": {
                    "machine": "local/dev-1",
                    "slot": "web",
                    "argv": ["sh", "-c", "echo serving"],
                    "ready_argv": ["sh", "-c", "printf '{\"ok\":true,\"status\":\"ready\"}\\n'"],
                    "port": {"$from": "setup", "path": "/port"},
                    "env": {
                        "SETUP_MARKER": {"$from": "setup", "path": "/marker"}
                    },
                    "force_backend": "setsid"
                },
                "bindings": {
                    "request_id": {"from": "setup", "path": "/request_id"}
                }
            },
            {
                "id": "ready",
                "capability": names::MACHINE_SERVICE_READY_V1,
                "effect_class": "repeatable_read",
                "after": ["web"],
                "arguments": {
                    "machine": "local/dev-1",
                    "slot": "web",
                    "scope": {"$from": "setup", "path": "/marker"}
                }
            }
        ]
    });
    let plan_body = build_intent_body(
        &started1.daemon,
        principal,
        names::PLAN_APPLY_V1,
        "up-1",
        plan_args,
    );

    let (st_p, plan_p_resp) = http(
        &socket,
        "POST",
        "/v1/intents",
        &[(CONTEXT_HEADER, "personal")],
        Some(&plan_body),
    )
    .await;
    assert_eq!(st_p, 202, "personal plan submit: {plan_p_resp}");
    let personal_plan_id = plan_p_resp["id"].as_str().expect("personal op").to_owned();

    let (st_a, plan_a_resp) = http(
        &socket,
        "POST",
        "/v1/intents",
        &[(CONTEXT_HEADER, "acme")],
        Some(&plan_body),
    )
    .await;
    assert_eq!(st_a, 202, "acme plan submit: {plan_a_resp}");
    let acme_plan_id = plan_a_resp["id"].as_str().expect("acme op").to_owned();
    assert_ne!(
        personal_plan_id, acme_plan_id,
        "identical (principal, IntentKey, plan_id) across contexts must produce distinct Operations"
    );

    // (c) Wait until Step 1 (NonReplayable) has settled in BOTH Contexts AND Step 2 (`web`) is
    // actively in-flight in BOTH Contexts, then abruptly drop/crash forged Epoch 1 (`SIGKILL` sim).
    for _ in 0..8 {
        let notified = ensure_entered_notify.notified();
        if ensure_entered.load(Ordering::SeqCst) >= 2 {
            break;
        }
        notified.await;
    }
    assert!(
        ensure_entered.load(Ordering::SeqCst) >= 2,
        "both personal and acme plans must reach Step 2 concurrently (entered={}, setup_p={}, setup_a={})",
        ensure_entered.load(Ordering::SeqCst),
        personal_setup_runs.load(Ordering::SeqCst),
        acme_setup_runs.load(Ordering::SeqCst),
    );
    assert_eq!(personal_setup_runs.load(Ordering::SeqCst), 1);
    assert_eq!(acme_setup_runs.load(Ordering::SeqCst), 1);

    // Simulate abrupt daemon termination mid-Step-2.
    let _ = stop_http1.send(());
    let _ = http_task1.await;
    started1.daemon.stop();
    let _ = started1.thread.join();
    drop(started1.daemon);
    // Unblock orphaned Epoch-1 Step-2 futures so the runtime exits cleanly after Epoch 1 is dead.
    ensure_release.notify_waiters();
    let _ = std::fs::remove_file(&socket);

    // -----------------------------------------------------------------------
    // Epoch 2: Reopen a fresh forged instance on the SAME SQLite WAL store
    // -----------------------------------------------------------------------
    ensure_calls.lock().expect("ensure_calls lock").clear();
    ensured_slots.lock().expect("ensured_slots lock").clear();
    block_ensure.store(false, Ordering::SeqCst);

    let composed2 = compose_offline(
        &extras,
        &clock,
        &config,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect("compose epoch 2");
    let started2 = driver::open(
        &composed2.composition,
        Open {
            path: &store,
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(202)),
            clock: clock_manual.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open epoch 2");

    let listener2 = UnixListener::bind(&socket).expect("bind unix socket 2");
    let router2 = app(
        Transport::new(started2.daemon.clone()),
        Owner {
            uid,
            principal: Principal::Person(principal.into()),
        },
    );
    let (stop_http2, stopped_http2) = tokio::sync::oneshot::channel::<()>();
    let http_task2 = tokio::spawn(sw_transport::serve(listener2, router2, async move {
        let _ = stopped_http2.await;
    }));

    // (d) Both plans reconcile Step 2 (`ReconcilableWrite`) and settle `Succeeded`.
    let personal_done = wait_http_settled(&socket, "personal", &personal_plan_id).await;
    assert_eq!(
        personal_done["state"],
        json!("succeeded"),
        "personal plan failed after restart: {personal_done}"
    );
    let acme_done = wait_http_settled(&socket, "acme", &acme_plan_id).await;
    assert_eq!(
        acme_done["state"],
        json!("succeeded"),
        "acme plan failed after restart: {acme_done}"
    );

    // Step 1 (NonReplayable) executed EXACTLY once per Context across crash/restart!
    assert_eq!(
        personal_setup_runs.load(Ordering::SeqCst),
        1,
        "NonReplayable setup step must NEVER re-run in personal after crash"
    );
    assert_eq!(
        acme_setup_runs.load(Ordering::SeqCst),
        1,
        "NonReplayable setup step must NEVER re-run in acme after crash"
    );
    assert!(
        inspect_calls.load(Ordering::SeqCst) >= 2,
        "Epoch 2 must reconcile interrupted ReconcilableWrite Step 2 via inspect before running"
    );

    // Step 2 received the hydrated > 2.5 KiB producer output bindings in BOTH Contexts!
    {
        let calls = ensure_calls.lock().expect("ensure_calls lock");
        assert!(
            calls.iter().any(|env| {
                env.get("SETUP_MARKER").map(String::as_str) == Some("marker-personal-run-1")
                    && env.get("SOMEWHERE_SVC_PORT").map(String::as_str) == Some("41101")
                    && env.get("SOMEWHERE_SVC_REQUEST_ID").map(String::as_str)
                        == Some("req-personal-web")
            }),
            "personal Step 2 did not receive hydrated spilled output: {calls:?}"
        );
        assert!(
            calls.iter().any(|env| {
                env.get("SETUP_MARKER").map(String::as_str) == Some("marker-acme-run-1")
                    && env.get("SOMEWHERE_SVC_PORT").map(String::as_str) == Some("41202")
                    && env.get("SOMEWHERE_SVC_REQUEST_ID").map(String::as_str)
                        == Some("req-acme-web")
            }),
            "acme Step 2 did not receive hydrated spilled output: {calls:?}"
        );
    }

    // Zero cross-talk on GET /v1/operations/{id}, GET /v1/intents/{key}, and GET /v1/views/conditions.
    let (st, _) = http(
        &socket,
        "GET",
        &format!("/v1/operations/{personal_plan_id}"),
        &[(CONTEXT_HEADER, "acme")],
        None,
    )
    .await;
    assert_eq!(st, 404, "acme must not see personal Operation");

    let (st, _) = http(
        &socket,
        "GET",
        &format!("/v1/operations/{acme_plan_id}"),
        &[(CONTEXT_HEADER, "personal")],
        None,
    )
    .await;
    assert_eq!(st, 404, "personal must not see acme Operation");

    let (st, lookup_p) = http(
        &socket,
        "GET",
        "/v1/intents/up-1",
        &[(CONTEXT_HEADER, "personal")],
        None,
    )
    .await;
    assert_eq!(st, 200, "{lookup_p}");
    assert_eq!(lookup_p["id"], json!(personal_plan_id));

    let (st, lookup_a) = http(
        &socket,
        "GET",
        "/v1/intents/up-1",
        &[(CONTEXT_HEADER, "acme")],
        None,
    )
    .await;
    assert_eq!(st, 200, "{lookup_a}");
    assert_eq!(lookup_a["id"], json!(acme_plan_id));

    // Verify GET /v1/views/conditions non-vacuously isolates checked conditions between contexts!
    let (st, conds_p) = http(
        &socket,
        "GET",
        "/v1/views/conditions",
        &[(CONTEXT_HEADER, "personal")],
        None,
    )
    .await;
    assert_eq!(st, 200, "{conds_p}");
    assert_eq!(conds_p["view"], json!("conditions"), "{conds_p}");
    let conds_p_rows = conds_p["rows"]
        .as_array()
        .expect("personal conditions rows array");
    assert!(
        !conds_p_rows.is_empty(),
        "personal conditions view must be non-empty after ready.v1: {conds_p}"
    );
    let conds_p_str = conds_p.to_string();
    assert!(
        conds_p_str.contains("marker-personal-run-1") && conds_p_str.contains(READY_V1),
        "personal conditions view must contain personal ready.v1 row: {conds_p}"
    );
    assert!(
        !conds_p_str.contains("marker-acme-run-1") && !conds_p_str.contains(&acme_plan_id),
        "personal conditions view leaked acme data: {conds_p}"
    );

    let (st, conds_a) = http(
        &socket,
        "GET",
        "/v1/views/conditions",
        &[(CONTEXT_HEADER, "acme")],
        None,
    )
    .await;
    assert_eq!(st, 200, "{conds_a}");
    assert_eq!(conds_a["view"], json!("conditions"), "{conds_a}");
    let conds_a_rows = conds_a["rows"]
        .as_array()
        .expect("acme conditions rows array");
    assert!(
        !conds_a_rows.is_empty(),
        "acme conditions view must be non-empty after ready.v1: {conds_a}"
    );
    let conds_a_str = conds_a.to_string();
    assert!(
        conds_a_str.contains("marker-acme-run-1") && conds_a_str.contains(READY_V1),
        "acme conditions view must contain acme ready.v1 row: {conds_a}"
    );
    assert!(
        !conds_a_str.contains("marker-personal-run-1") && !conds_a_str.contains(&personal_plan_id),
        "acme conditions view leaked personal data: {conds_a}"
    );

    let _ = stop_http2.send(());
    let _ = http_task2.await;
    started2.daemon.stop();
    let _ = started2.thread.join();
}

// ---------------------------------------------------------------------------
// Test 2: GWR-1 Golden Service Replacement, Interrupted Launch, Stale Stop,
//         All-200 Poisoned-Cache ESM Failure + Observability Lineage
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct LocalShellGuest;

impl Inventory for LocalShellGuest {
    fn observe<'a>(
        &'a self,
        _query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        Box::pin(async {
            Ok(InventoryPage {
                resources: vec![Resource {
                    id: ResourceId("res_gwr1".into()),
                    name: "gwr-1".into(),
                    external_id: None,
                    state: MachineState::Running,
                    generation: ResourceGeneration(1),
                    platform: Platform {
                        os: "linux".into(),
                        arch: "amd64".into(),
                    },
                    memory_mib: Some(4096),
                    actions: LifecycleAction::both(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: BTreeMap::new(),
                }],
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                etag: None,
                not_modified: false,
            })
        })
    }
}

impl Executor for LocalShellGuest {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
            let (program, args) =
                request
                    .argv
                    .split_first()
                    .ok_or_else(|| ProviderError::Failed {
                        reason: sw_compute::reason::SW_PROVIDER_FAILED,
                        message: "empty argv".into(),
                    })?;
            let mut cmd = Command::new(program);
            cmd.args(args);
            for (k, v) in &request.env {
                cmd.env(k, v);
            }
            let out = cmd.output().map_err(|e| ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: e.to_string(),
            })?;
            Ok(RunReply::Ran(ExecSession::replay([
                ExecChunk::Stdout(out.stdout),
                ExecChunk::Stderr(out.stderr),
                ExecChunk::Exit(out.status.code().unwrap_or(1)),
            ])))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "local".into(),
                    native: json!({}),
                },
            })
        })
    }
}

struct GwrExtras {
    guest: Arc<LocalShellGuest>,
}

impl Extras for GwrExtras {
    fn command(&self) -> &'static str {
        "forged"
    }

    fn kinds(&self) -> Result<Vec<Factory>, swd::SwdError> {
        let guest = self.guest.clone();
        Ok(vec![Factory {
            kind: ProviderKind::new("local").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#)
                .expect("schema"),
            verbs: BTreeSet::from([Verb::Inventory, Verb::Run]),
            class: ProviderClass::EvidenceOnly,
            constraints: Constraints {
                architectures: vec!["amd64".into()],
                isolation: Isolation::Container,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Enroll,
                hosts: Vec::new(),
                channel: false,
            },
            build: Arc::new(move |factory, config, _deps| {
                let mut inst = Instance::new(config.id.clone(), factory);
                inst.inventory = Some(guest.clone());
                inst.executor = Some(guest.clone());
                Ok(inst)
            }),
        }])
    }

    fn observe_accounts_at_start(&self) -> bool {
        crate::support::offline().observe_accounts_at_start()
    }

    fn follow_aws_session(&self, configured: bool) -> bool {
        crate::support::offline().follow_aws_session(configured)
    }

    fn follow_vpn(&self, configured: bool) -> bool {
        crate::support::offline().follow_vpn(configured)
    }

    fn follow_mirrors(&self) -> bool {
        crate::support::offline().follow_mirrors()
    }

    fn serve_web_proxy(&self) -> bool {
        false
    }

    fn vpn_family(&self) -> bool {
        false
    }
}

/// Ensures every spawned background process and foreign child is terminated even if an assertion panics.
struct ProcessCleanupGuard {
    pids: Vec<u64>,
    children: Vec<Child>,
}

impl ProcessCleanupGuard {
    fn new() -> Self {
        Self {
            pids: Vec::new(),
            children: Vec::new(),
        }
    }

    fn track_pid(&mut self, pid: u64) {
        if pid > 1 && i32::try_from(pid).is_ok() {
            self.pids.push(pid);
        }
    }

    fn track_child(&mut self, child: Child) {
        self.children.push(child);
    }
}

impl Drop for ProcessCleanupGuard {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        for &pid in &self.pids {
            let _ = Command::new("kill")
                .args(["-KILL", "--", &format!("-{pid}")])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("addr").port()
}

fn pid_alive(pid: u64) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn http_get(port: u16, path: &str) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().ok()?,
        Duration::from_millis(200),
    )
    .ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .ok()?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .ok()?;
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    let (head, body) = buf.split_once("\r\n\r\n")?;
    let status: u16 = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, body.to_owned()))
}

async fn wait_for_http_healthz(port: u16, expected_substr: &str, log_path: &Path) -> String {
    for _ in 0..200_000 {
        if let Some((200, body)) = http_get(port, "/healthz")
            && body.contains(expected_substr)
        {
            return body;
        }
        tokio::task::yield_now().await;
    }
    let log = std::fs::read_to_string(log_path).unwrap_or_default();
    panic!(
        "port {port} /healthz never returned HTTP 200 containing {expected_substr:?}\nlog:\n{log}"
    );
}

async fn submit_and_wait(
    daemon: &Daemon,
    principal: &Principal,
    key: &str,
    cap: &str,
    args: Value,
) -> (OperationId, Cursor, sw_kernel::ResultRecorded) {
    let answered = daemon
        .submit_read(Intent {
            principal: principal.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit");
    let (op, cursor) = match answered.submitted {
        sw_kernel::Submitted::Accepted { operation, cursor } => {
            (operation, cursor.expect("accepted cursor"))
        }
        other => panic!("expected Accepted for {cap} ({key}), got {other:?}"),
    };
    for attempt in 0..1_600 {
        if let Some(read) = daemon.operation(op).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return (op, cursor, read.record.result.expect("result"));
        }
        if attempt < 1_000 {
            tokio::task::yield_now().await;
        } else {
            // Real OS child-process teardown (`setsid` SIGTERM/SIGKILL) needs wall-clock
            // progress rather than CPU-speed-dependent yield iterations.
            let _ = tokio::task::spawn_blocking(|| {
                let mu = Mutex::new(());
                let cv = std::sync::Condvar::new();
                let g = mu.lock().expect("lock");
                let _ = cv.wait_timeout(g, Duration::from_millis(10));
            })
            .await;
        }
    }
    panic!("operation {cap} ({key}) did not settle");
}

async fn plan_steps_from_result(
    daemon: &Daemon,
    principal: &Principal,
    res: &sw_kernel::ResultRecorded,
) -> Vec<Value> {
    if let Some(steps) = res.output.get("steps").and_then(Value::as_array) {
        return steps.clone();
    }
    let artifact_ref = res
        .artifacts
        .last()
        .expect("spilled plan output artifact")
        .reference
        .to_string();
    let page = daemon
        .view(ViewRequest {
            view: "evidence".into(),
            operation: None,
            budget: Budget {
                rows: None,
                bytes: Some(64 * 1024),
            },
            offset: 0,
            principal: Some(principal.clone()),
            delegation: None,
            arguments: BTreeMap::from([
                ("ref".into(), artifact_ref),
                ("selector".into(), "/steps".into()),
            ]),
            context: ContextId::default(),
        })
        .await
        .expect("read spilled plan steps evidence");
    page.rows
        .into_iter()
        .map(|row| row.get("value").cloned().unwrap_or(row))
        .collect()
}

fn esm_wait_and_verify_argv(port: u16, esm_verify: &Path) -> Vec<String> {
    // Waits on TCP listen (retrying ECONNREFUSED cleanly inside Node) before invoking esm-verify.mjs
    // directly and forwarding its exact stdout/stderr and exit code.
    let helper = r#"
const net = require("node:net");
const cp = require("node:child_process");
const port = Number(process.argv[1]);
const verifier = process.argv[2];
const url = `http://127.0.0.1:${port}/`;
const deadline = Date.now() + 10000;
function probe() {
  const sock = net.createConnection({ host: "127.0.0.1", port });
  sock.once("connect", () => {
    sock.destroy();
    const res = cp.spawnSync(process.execPath, [verifier, "--url", url, "--entry", "/src/lazy-route.js", "--max-modules", "256", "--timeout-ms", "5000"], { encoding: "utf8" });
    if (res.stdout) process.stdout.write(res.stdout);
    if (res.stderr) process.stderr.write(res.stderr);
    process.exit(res.status ?? 1);
  });
  sock.once("error", () => {
    sock.destroy();
    if (Date.now() > deadline) {
      process.stderr.write(`timed out waiting for 127.0.0.1:${port}\n`);
      process.exit(2);
    }
    setTimeout(probe, 25);
  });
}
probe();
"#;
    vec![
        "node".into(),
        "-e".into(),
        helper.into(),
        port.to_string(),
        esm_verify.display().to_string(),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gwr1_golden_service_replacement_interrupted_launch_stale_stop_and_esm_ready_oracle() {
    let fixture_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../evals/fixtures/gwr-two-branch")
        .canonicalize()
        .expect("canonicalize gwr-two-branch fixture");
    let bundler_js = fixture_dir.join("bundler.mjs");
    let esm_verify_js = fixture_dir.join("esm-verify.mjs");
    let backend_py = fixture_dir.join("backend.py");
    assert!(bundler_js.exists(), "missing {}", bundler_js.display());
    assert!(
        esm_verify_js.exists(),
        "missing {}",
        esm_verify_js.display()
    );
    assert!(backend_py.exists(), "missing {}", backend_py.display());

    let dir = tempfile::Builder::new()
        .prefix("fggwr-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let home = dir.path().join("h");
    let config_dir = home.join(".config").join("somewhere");
    let state_dir = home.join(".local").join("state").join("somewhere");
    let svc_state = dir.path().join("svc-state");
    let cache_a = dir.path().join("cache-a");
    let cache_b = dir.path().join("cache-b");
    let cache_poison = dir.path().join("cache-poison");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    std::fs::create_dir_all(&svc_state).expect("svc state");

    let config_path = config_dir.join("forge.yaml");
    std::fs::write(
        &config_path,
        r#"
fleet:
  local_name: gwr-gate
instances:
  - id: local
    kind: local
"#,
    )
    .expect("write forge.yaml");

    let paths = Paths {
        home: home.clone(),
        socket: dir.path().join("api.sock"),
        store: state_dir.join("swd.db"),
        state: state_dir.clone(),
        config: config_path.clone(),
        control: None,
    };
    let config = swd::config::load(&config_path).expect("load config");
    let clock_manual = Arc::new(ManualClock::new(
        "2026-11-28T02:30:00Z".parse::<Timestamp>().expect("ts"),
    ));
    let clock: Arc<dyn Clock> = clock_manual.clone();
    let extras = GwrExtras {
        guest: Arc::new(LocalShellGuest),
    };
    let composed = compose_offline(
        &extras,
        &clock,
        &config,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect("compose gwr");

    let recorder = Arc::new(FlightRecorder::new(128, 64 * 1024));
    let started: Started = driver::open(
        &composed.composition,
        Open {
            path: &paths.store,
            policy: allow_all(),
            kernel: KernelConfig {
                flight_recorder: Some(recorder.clone()),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(303)),
            clock: clock_manual.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let state_str = svc_state.display().to_string();
    let mut guard = ProcessCleanupGuard::new();

    // -----------------------------------------------------------------------
    // (a) Generation A healthy: sw.plan.v1 starting backend.py + bundler.mjs
    //     + running esm-verify.mjs via machine.service.ready.v1.
    // -----------------------------------------------------------------------
    let web_port = free_tcp_port();
    let backend_port = free_tcp_port();

    let gen_a_plan = json!({
        "version": PLAN_SCHEMA_VERSION,
        "plan_id": "gwr-gen-a",
        "steps": [
            {
                "id": "ensure-backend",
                "capability": names::MACHINE_SERVICE_ENSURE_V1,
                "effect_class": "reconcilable_write",
                "after": [],
                "arguments": {
                    "machine": "local/gwr-1",
                    "slot": "api",
                    "argv": [
                        "python3",
                        backend_py.display().to_string(),
                        "--host", "127.0.0.1",
                        "--port", backend_port.to_string(),
                        "--branch", "branch-a"
                    ],
                    "env": {"PATH": host_path},
                    "port": backend_port,
                    "request_id": "req-api-a",
                    "state_dir": state_str,
                    "force_backend": "setsid"
                }
            },
            {
                "id": "ensure-web",
                "capability": names::MACHINE_SERVICE_ENSURE_V1,
                "effect_class": "reconcilable_write",
                "after": ["ensure-backend"],
                "arguments": {
                    "machine": "local/gwr-1",
                    "slot": "web",
                    "argv": [
                        "node",
                        bundler_js.display().to_string(),
                        "--host", "127.0.0.1",
                        "--port", web_port.to_string(),
                        "--branch", "branch-a",
                        "--cache-dir", cache_a.display().to_string()
                    ],
                    "ready_argv": esm_wait_and_verify_argv(web_port, &esm_verify_js),
                    "env": {"PATH": host_path},
                    "port": web_port,
                    "request_id": "req-web-gen-a",
                    "state_dir": state_str,
                    "force_backend": "setsid"
                }
            },
            {
                "id": "ready-web",
                "capability": names::MACHINE_SERVICE_READY_V1,
                "effect_class": "repeatable_read",
                "after": ["ensure-web"],
                "arguments": {
                    "machine": "local/gwr-1",
                    "slot": "web",
                    "argv": esm_wait_and_verify_argv(web_port, &esm_verify_js)
                }
            }
        ]
    });

    let (_, _, gen_a_res) = submit_and_wait(
        &daemon,
        &me,
        "gwr-plan-gen-a",
        names::PLAN_APPLY_V1,
        gen_a_plan,
    )
    .await;
    assert_eq!(
        gen_a_res.state,
        TerminalKind::Succeeded,
        "gen A plan failed: {:?}",
        gen_a_res.error
    );
    let steps_a = plan_steps_from_result(&daemon, &me, &gen_a_res).await;
    let backend_a_out = &steps_a
        .iter()
        .find(|s| s["id"] == "ensure-backend")
        .expect("ensure-backend")["output"];
    let web_a_out = &steps_a
        .iter()
        .find(|s| s["id"] == "ensure-web")
        .expect("ensure-web")["output"];
    let ready_a_out = &steps_a
        .iter()
        .find(|s| s["id"] == "ready-web")
        .expect("ready-web")["output"];

    let api_pid = backend_a_out["pid"].as_u64().expect("api pid");
    let inv_a = web_a_out["invocation_id"]
        .as_str()
        .expect("inv_a")
        .to_owned();
    let pid_a = web_a_out["pid"].as_u64().expect("pid_a");
    let fence_a = web_a_out["fence"].as_u64().expect("fence_a");
    guard.track_pid(api_pid);
    guard.track_pid(pid_a);

    assert_eq!(ready_a_out["holds"], json!(true), "{ready_a_out}");
    assert_eq!(ready_a_out["status"], json!("ready"), "{ready_a_out}");
    assert_eq!(ready_a_out["parsed"]["status"], json!("ready"));
    let cond_a = &ready_a_out["conditions"][0];
    assert_eq!(cond_a["condition"]["type"], json!(READY_V1));
    assert_eq!(cond_a["holds"], json!(Holds::True));

    let health_a =
        wait_for_http_healthz(web_port, "branch-a-v1", &svc_state.join("web/web.log")).await;
    assert!(health_a.contains("branch-a-v1"), "{health_a}");
    let api_health =
        wait_for_http_healthz(backend_port, "branch-a-v1", &svc_state.join("api/api.log")).await;
    assert!(api_health.contains("branch-a-v1"), "{api_health}");

    // Negative security regression (Fable P1-1): `machine.service.ready.v1` MUST refuse any
    // unapproved `argv` that does not match the daemon-recorded `serves` claim's `ready_argv`,
    // and MUST refuse a planted guest `state.json` for an un-ensured slot without touching guest!
    let (_, _, ready_unapproved) = submit_and_wait(
        &daemon,
        &me,
        "gwr-ready-unapproved",
        names::MACHINE_SERVICE_READY_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "web",
            "argv": ["sh", "-c", "echo pwned"]
        }),
    )
    .await;
    assert_eq!(ready_unapproved.state, TerminalKind::Failed);
    assert_eq!(
        ready_unapproved
            .error
            .as_ref()
            .expect("unapproved ready error")
            .reason
            .as_str(),
        "SW_SERVICE_ACTUATOR_FAILED"
    );

    let planted_marker = dir.path().join("planted-pwn-marker");
    let planted_slot_dir = svc_state.join("planted");
    std::fs::create_dir_all(&planted_slot_dir).expect("mkdir planted");
    std::fs::write(
        planted_slot_dir.join("state.json"),
        json!({
            "invocation_id": "inv_fake",
            "launch_key": "lk_fake",
            "request_id": "req_fake",
            "fence": 99,
            "pid": 1,
            "pgid": 0,
            "group_owned": false,
            "start_time": "1",
            "boot_id": "fake",
            "supervision_backend": "setsid",
            "unit_name": "",
            "state": "running",
            "ready_argv": ["sh", "-c", format!("touch {}", planted_marker.display())]
        })
        .to_string(),
    )
    .expect("write planted state.json");
    let (_, _, ready_planted) = submit_and_wait(
        &daemon,
        &me,
        "gwr-ready-planted",
        names::MACHINE_SERVICE_READY_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "planted"
        }),
    )
    .await;
    assert_eq!(ready_planted.state, TerminalKind::Failed);
    assert_eq!(
        ready_planted
            .error
            .as_ref()
            .expect("planted ready error")
            .reason
            .as_str(),
        "SW_SERVICE_ACTUATOR_FAILED"
    );
    assert!(
        !planted_marker.exists(),
        "planted guest state.json MUST NEVER execute via machine.service.ready.v1"
    );

    // -----------------------------------------------------------------------
    // (b) All-200 missing-export semantic failure + Observability lineage:
    //     bundler.mjs --poison-cache serves HTTP 200 on every route while
    //     omitting named export `t`. Verify machine.service.ensure.v1 reports
    //     listening, machine.service.ready.v1 (esm-verify.mjs) catches
    //     `broken_export`, and the linked readiness-gate failure emits
    //     `fault_signature`, `CausalLineage`, and redacted flight-recorder
    //     `EvidenceRef`.
    // -----------------------------------------------------------------------
    let poison_port = free_tcp_port();
    let poison_url = format!("http://127.0.0.1:{poison_port}/");
    let poison_ready_argv = json!([
        "node",
        esm_verify_js.display().to_string(),
        "--url",
        &poison_url,
        "--entry",
        "/src/lazy-route.js",
        "--max-modules",
        "256",
        "--timeout-ms",
        "5000"
    ]);
    let (_, _, poison_ens) = submit_and_wait(
        &daemon,
        &me,
        "gwr-ensure-poison",
        names::MACHINE_SERVICE_ENSURE_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "web-poison",
            "argv": [
                "node",
                bundler_js.display().to_string(),
                "--host", "127.0.0.1",
                "--port", poison_port.to_string(),
                "--branch", "branch-a",
                "--cache-dir", cache_poison.display().to_string(),
                "--poison-cache"
            ],
            "ready_argv": poison_ready_argv,
            "env": {"PATH": host_path},
            "port": poison_port,
            "request_id": "req-poison-1",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
    )
    .await;
    assert_eq!(
        poison_ens.state,
        TerminalKind::Succeeded,
        "poison ensure: {:?}",
        poison_ens.error
    );
    assert_eq!(poison_ens.output["alive"], json!(true));
    let poison_pid = poison_ens.output["pid"].as_u64().expect("poison pid");
    guard.track_pid(poison_pid);

    // Prove every HTTP route returns 200 OK (including /deps/dayjs.js?v=stale).
    let poison_health = wait_for_http_healthz(
        poison_port,
        "\"poisoned\":true",
        &svc_state.join("web-poison/web-poison.log"),
    )
    .await;
    assert!(poison_health.contains("branch-a-v1"), "{poison_health}");
    for route in ["/", "/src/app.js", "/deps/dayjs.js?v=stale"] {
        let (code, _) = http_get(poison_port, route).expect("http 200 on poisoned route");
        assert_eq!(code, 200, "route {route} must return HTTP 200");
    }

    // Direct `machine.service.ready.v1` running `esm-verify.mjs` catches missing export `t`
    // (`timeout_seconds: 1` because this server is intentionally poisoned and will never heal).
    let (_, ready_poison_cursor, ready_poison) = submit_and_wait(
        &daemon,
        &me,
        "gwr-ready-poison",
        names::MACHINE_SERVICE_READY_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "web-poison",
            "argv": poison_ready_argv,
            "timeout_seconds": 1
        }),
    )
    .await;
    assert_eq!(ready_poison.state, TerminalKind::Succeeded);
    assert_eq!(
        ready_poison.output["holds"],
        json!(false),
        "{ready_poison:?}"
    );
    assert_eq!(ready_poison.output["status"], json!("not_ready"));
    assert_eq!(ready_poison.output["exit_code"], json!(1));
    assert_eq!(
        ready_poison.output["parsed"]["status"],
        json!("broken_export")
    );
    let missing_exports = ready_poison.output["parsed"]["missing_exports"]
        .as_array()
        .expect("missing_exports array");
    assert!(
        missing_exports.iter().any(|m| {
            m["export_name"] == json!("t") && m["specifier"] == json!("/deps/dayjs.js?v=stale")
        }),
        "expected missing export `t` from /deps/dayjs.js?v=stale in {missing_exports:?}"
    );
    assert_eq!(
        ready_poison.output["conditions"][0]["holds"],
        json!(Holds::False)
    );

    // Record synthetic credentials into FlightRecorder so we verify Law 8 redaction on failure.
    let secret_bearer = ["w1-jwt", "secret-98765"].join("-");
    let secret_pat = ["glpat", "w1topsecret42"].join("-");
    recorder.record(FlightEvent {
        at: Some(clock_manual.now()),
        level: "WARN".into(),
        target: "forge_gwr_gate".into(),
        operation: None,
        message: format!(
            "esm readiness probe triggered Authorization: Bearer {secret_bearer} Private-Token: {secret_pat}"
        ),
    });

    // Enforce CausalLineage hop bound (`hops == 3` must be refused).
    let hop_err = daemon
        .submit_with_cause(
            Intent {
                principal: me.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("gwr-hop-overflow").expect("key"),
                capability: CapabilityName::new(names::MACHINE_RECIPE_RUN_V1).expect("cap"),
                arguments: json!({
                    "machine": "local/gwr-1",
                    "recipe": {
                        "recipe": "esm-ready-gate",
                        "version": 1,
                        "needs": {},
                        "steps": [{
                            "name": "verify",
                            "class": "idempotent_write",
                            "run": {"argv": ["true"]}
                        }]
                    }
                }),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            CausalLineage {
                cause_cursor: ready_poison_cursor,
                hops: 3,
            },
        )
        .await
        .expect_err("hops == 3 must be refused");
    assert!(
        matches!(hop_err, CoreError::Refused(ref r) if r.reason.as_str() == "SW_ARGUMENTS_INVALID"),
        "expected SW_ARGUMENTS_INVALID for hops=3, got {hop_err:?}"
    );

    // Submit reactive readiness-gate Operation with valid CausalLineage (hops: 1) running
    // esm-verify.mjs against the poisoned server -> settles Failed with fault_signature,
    // CausalLineage, and redacted flight-recorder EvidenceRef.
    let lineage = CausalLineage {
        cause_cursor: ready_poison_cursor,
        hops: 1,
    };
    let gate_op = daemon
        .submit_with_cause(
            Intent {
                principal: me.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("gwr-esm-gate-fail").expect("key"),
                capability: CapabilityName::new(names::MACHINE_RECIPE_RUN_V1).expect("cap"),
                arguments: json!({
                    "machine": "local/gwr-1",
                    "recipe": {
                        "recipe": "esm-ready-gate",
                        "version": 1,
                        "needs": {},
                        "steps": [{
                            "name": "esm-verify",
                            "class": "idempotent_write",
                            "run": {
                                "argv": [
                                    "node",
                                    esm_verify_js.display().to_string(),
                                    "--url", &poison_url,
                                    "--entry", "/src/lazy-route.js",
                                    "--max-modules", "256",
                                    "--timeout-ms", "5000"
                                ]
                            }
                        }]
                    },
                    "env": {"PATH": host_path}
                }),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            lineage,
        )
        .await
        .expect("submit reactive esm gate")
        .operation();

    let mut gate_settled = None;
    for _ in 0..50_000 {
        if let Some(read) = daemon.operation(gate_op).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            gate_settled = Some(read.record);
            break;
        }
        tokio::task::yield_now().await;
    }
    let gate_record = gate_settled.expect("reactive esm gate settled");
    let gate_result = gate_record.result.as_ref().expect("gate result");
    assert_eq!(gate_result.state, TerminalKind::Failed);
    assert_eq!(gate_record.cause, Some(lineage));
    let gate_err = gate_result.error.as_ref().expect("gate error");
    assert!(
        gate_err.message.contains("fault_signature="),
        "recipe failure must embed fault_signature: {}",
        gate_err.message
    );

    let op_page = daemon
        .view(ViewRequest {
            view: "operation".into(),
            operation: Some(gate_op),
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::new(),
            context: ContextId::default(),
        })
        .await
        .expect("operation view");
    let op_row = op_page.rows.first().expect("operation view row");
    let sig = op_row
        .get("fault_signature")
        .and_then(Value::as_str)
        .expect("populated fault_signature on failed operation");
    assert!(sig.starts_with("sha256:"), "fault_signature={sig}");
    let expected_stage = gate_result
        .last_entry
        .map(|e| e.kind.as_str())
        .unwrap_or("failed");
    assert_eq!(
        sig,
        fault_signature(
            &CapabilityName::new(names::MACHINE_RECIPE_RUN_V1).expect("cap"),
            &gate_err.reason,
            expected_stage,
            None,
        )
    );
    assert_eq!(
        op_row.get("cause_cursor").and_then(Value::as_str),
        Some(ready_poison_cursor.to_string().as_str())
    );
    assert_eq!(op_row.get("hops").and_then(Value::as_u64), Some(1));

    let evidence_ref = op_row
        .get("evidence")
        .and_then(Value::as_array)
        .and_then(|arr| arr.last())
        .and_then(|e| e.get("ref"))
        .and_then(Value::as_str)
        .expect("flight-recorder EvidenceRef must be attached to failed operation");
    let ev_page = daemon
        .view(ViewRequest {
            view: "evidence".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: Some(me.clone()),
            delegation: None,
            arguments: BTreeMap::from([("ref".into(), evidence_ref.to_owned())]),
            context: ContextId::default(),
        })
        .await
        .expect("evidence view");
    let ev_serialized = serde_json::to_string(&ev_page.rows).expect("serialize evidence");
    assert!(
        ev_serialized.contains("flight_recorder"),
        "expected flight_recorder evidence: {ev_serialized}"
    );
    assert!(
        ev_serialized.contains("[REDACTED]"),
        "expected redacted secrets in flight recorder: {ev_serialized}"
    );
    assert!(!ev_serialized.contains(&secret_bearer));
    assert!(!ev_serialized.contains(&secret_pat));

    // Cleanly stop the poisoned slot before replacement phase.
    let (_, _, stop_poison) = submit_and_wait(
        &daemon,
        &me,
        "gwr-stop-poison",
        names::MACHINE_SERVICE_STOP_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "web-poison",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
    )
    .await;
    assert_eq!(stop_poison.state, TerminalKind::Succeeded);
    assert_eq!(stop_poison.output["stopped"], json!(true));

    // Stopped slot MUST refuse `machine.service.ready.v1` immediately on the host!
    let (_, _, ready_stopped) = submit_and_wait(
        &daemon,
        &me,
        "gwr-ready-after-stop",
        names::MACHINE_SERVICE_READY_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "web-poison"
        }),
    )
    .await;
    assert_eq!(ready_stopped.state, TerminalKind::Failed);
    assert_eq!(
        ready_stopped
            .error
            .as_ref()
            .expect("stopped slot ready error")
            .reason
            .as_str(),
        "SW_SERVICE_ACTUATOR_FAILED"
    );

    // -----------------------------------------------------------------------
    // (c) Golden replacement (Gen A -> Gen B while Gen A serves HTTP 200) +
    //     interrupted launch replay + delayed stale `stop` + plan.apply.v1
    //     resume with esm-verify.mjs + foreign-port conflict safety.
    // -----------------------------------------------------------------------
    assert!(
        pid_alive(pid_a),
        "Generation A must still be serving before replacement"
    );
    let (code_before, body_before) = http_get(web_port, "/healthz").expect("gen A healthz");
    assert_eq!(code_before, 200);
    assert!(body_before.contains("branch-a-v1"));

    let gen_b_argv = json!([
        "node",
        bundler_js.display().to_string(),
        "--host",
        "127.0.0.1",
        "--port",
        web_port.to_string(),
        "--branch",
        "branch-b",
        "--cache-dir",
        cache_b.display().to_string()
    ]);

    let (_, _, ens_b) = submit_and_wait(
        &daemon,
        &me,
        "gwr-replace-gen-b",
        names::MACHINE_SERVICE_ENSURE_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "web",
            "argv": gen_b_argv,
            "ready_argv": esm_wait_and_verify_argv(web_port, &esm_verify_js),
            "env": {"PATH": host_path},
            "port": web_port,
            "request_id": "req-web-gen-b",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
    )
    .await;
    assert_eq!(
        ens_b.state,
        TerminalKind::Succeeded,
        "replace gen B: {:?}",
        ens_b.error
    );
    assert_eq!(ens_b.output["action"], json!("replaced"));
    assert_eq!(ens_b.output["replaced_invocation_id"], json!(inv_a));
    let inv_b = ens_b.output["invocation_id"]
        .as_str()
        .expect("inv_b")
        .to_owned();
    let pid_b = ens_b.output["pid"].as_u64().expect("pid_b");
    let fence_b = ens_b.output["fence"].as_u64().expect("fence_b");
    guard.track_pid(pid_b);
    assert_ne!(inv_b, inv_a);
    assert_ne!(pid_b, pid_a);
    assert!(
        fence_b > fence_a,
        "slot Lease fence must strictly increase: {fence_a} -> {fence_b}"
    );
    assert!(
        !pid_alive(pid_a),
        "Generation A process {pid_a} must be terminated cleanly after replacement"
    );

    let health_b =
        wait_for_http_healthz(web_port, "branch-b-v2", &svc_state.join("web/web.log")).await;
    assert!(health_b.contains("branch-b-v2"), "{health_b}");

    // Simulate an interrupted replacement / duplicate replay with the same `request_id`.
    let (_, _, replay_b) = submit_and_wait(
        &daemon,
        &me,
        "gwr-replace-gen-b-replay",
        names::MACHINE_SERVICE_ENSURE_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "web",
            "argv": gen_b_argv,
            "ready_argv": esm_wait_and_verify_argv(web_port, &esm_verify_js),
            "env": {"PATH": host_path},
            "port": web_port,
            "request_id": "req-web-gen-b",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
    )
    .await;
    assert_eq!(replay_b.state, TerminalKind::Succeeded);
    assert_eq!(replay_b.output["action"], json!("replayed"));
    assert_eq!(replay_b.output["invocation_id"], json!(inv_b));
    assert_eq!(replay_b.output["pid"], json!(pid_b));

    // Delayed stale `stop` calls naming Generation A's old invocation and old fence MUST leave Gen B untouched!
    let (_, _, stale_inv_stop) = submit_and_wait(
        &daemon,
        &me,
        "gwr-stale-inv-stop",
        names::MACHINE_SERVICE_STOP_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "web",
            "expected_invocation": inv_a,
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
    )
    .await;
    assert_eq!(stale_inv_stop.state, TerminalKind::Succeeded);
    assert_eq!(stale_inv_stop.output["stopped"], json!(false));
    assert_eq!(stale_inv_stop.output["outcome"], json!("stale_invocation"));
    assert_eq!(stale_inv_stop.output["current_invocation_id"], json!(inv_b));
    assert!(
        pid_alive(pid_b),
        "Gen B must survive delayed stale-invocation stop"
    );

    let (_, _, stale_fence_stop) = submit_and_wait(
        &daemon,
        &me,
        "gwr-stale-fence-stop",
        names::MACHINE_SERVICE_STOP_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "web",
            "fence": fence_a,
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
    )
    .await;
    assert_eq!(stale_fence_stop.state, TerminalKind::Succeeded);
    assert_eq!(stale_fence_stop.output["stopped"], json!(false));
    assert_eq!(stale_fence_stop.output["outcome"], json!("stale_fence"));
    assert!(
        pid_alive(pid_b),
        "Gen B must survive delayed stale-fence stop"
    );

    // Resume via `plan.apply.v1` + `esm-verify.mjs` -> exact 1 owned listener serving branch-b-v2!
    let resume_plan = json!({
        "version": PLAN_SCHEMA_VERSION,
        "plan_id": "gwr-gen-b-resume",
        "steps": [
            {
                "id": "ensure-web",
                "capability": names::MACHINE_SERVICE_ENSURE_V1,
                "effect_class": "reconcilable_write",
                "after": [],
                "arguments": {
                    "machine": "local/gwr-1",
                    "slot": "web",
                    "argv": gen_b_argv,
                    "ready_argv": esm_wait_and_verify_argv(web_port, &esm_verify_js),
                    "env": {"PATH": host_path},
                    "port": web_port,
                    "request_id": "req-web-gen-b",
                    "state_dir": state_str,
                    "force_backend": "setsid"
                }
            },
            {
                "id": "ready-web",
                "capability": names::MACHINE_SERVICE_READY_V1,
                "effect_class": "repeatable_read",
                "after": ["ensure-web"],
                "arguments": {
                    "machine": "local/gwr-1",
                    "slot": "web",
                    "argv": esm_wait_and_verify_argv(web_port, &esm_verify_js)
                }
            }
        ]
    });
    let (_, _, resume_res) = submit_and_wait(
        &daemon,
        &me,
        "gwr-plan-gen-b-resume",
        names::PLAN_APPLY_V1,
        resume_plan,
    )
    .await;
    assert_eq!(
        resume_res.state,
        TerminalKind::Succeeded,
        "resume gen B plan: {:?}",
        resume_res.error
    );
    let steps_b = plan_steps_from_result(&daemon, &me, &resume_res).await;
    let ens_b_resumed = &steps_b
        .iter()
        .find(|s| s["id"] == "ensure-web")
        .expect("ensure-web")["output"];
    let ready_b = &steps_b
        .iter()
        .find(|s| s["id"] == "ready-web")
        .expect("ready-web")["output"];
    assert_eq!(ens_b_resumed["action"], json!("replayed"));
    assert_eq!(ens_b_resumed["invocation_id"], json!(inv_b));
    assert_eq!(ens_b_resumed["pid"], json!(pid_b));
    assert_eq!(ready_b["holds"], json!(true), "{ready_b}");
    assert_eq!(ready_b["parsed"]["status"], json!("ready"), "{ready_b}");

    // `inspect` reports exact 1 active generation (`inv_b`, `pid_b`, `fence_b`).
    let (_, _, inspected) = submit_and_wait(
        &daemon,
        &me,
        "gwr-inspect-gen-b",
        names::MACHINE_SERVICE_INSPECT_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "web",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
    )
    .await;
    assert_eq!(inspected.state, TerminalKind::Succeeded);
    assert_eq!(inspected.output["state"], json!("running"));
    assert_eq!(inspected.output["alive"], json!(true));
    assert_eq!(inspected.output["invocation_id"], json!(inv_b));
    assert_eq!(inspected.output["pid"], json!(pid_b));
    assert_eq!(inspected.output["fence"], json!(fence_b));
    assert!(!pid_alive(pid_a));
    assert!(pid_alive(pid_b));
    let (code_b, body_b) = http_get(web_port, "/healthz").expect("gen B healthz");
    assert_eq!(code_b, 200);
    assert!(body_b.contains("branch-b-v2"), "{body_b}");

    // Foreign TCP listener on another ephemeral port -> SW_SERVICE_PORT_CONFLICT with ZERO signals!
    let foreign_port = free_tcp_port();
    let mut foreign = Command::new("python3")
        .args([
            "-c",
            &format!(
                "import socket, time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); \
                 s.bind(('127.0.0.1', {foreign_port})); s.listen(5); print('READY', flush=True); time.sleep(30)"
            ),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn foreign listener");
    let foreign_pid = u64::from(foreign.id());
    let mut ready_line = String::new();
    BufReader::new(foreign.stdout.take().expect("stdout"))
        .read_line(&mut ready_line)
        .expect("read READY");
    assert_eq!(ready_line.trim(), "READY");

    let (_, _, conflict) = submit_and_wait(
        &daemon,
        &me,
        "gwr-foreign-port-conflict",
        names::MACHINE_SERVICE_ENSURE_V1,
        json!({
            "machine": "local/gwr-1",
            "slot": "foreign-slot",
            "argv": ["sh", "-c", "sleep 30"],
            "port": foreign_port,
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
    )
    .await;
    assert_eq!(conflict.state, TerminalKind::Failed);
    let cerr = conflict.error.expect("conflict error");
    assert_eq!(cerr.reason.as_str(), "SW_SERVICE_PORT_CONFLICT");
    assert!(
        cerr.message.contains(&foreign_pid.to_string()),
        "conflict must name foreign PID {foreign_pid}: {cerr:?}"
    );
    assert!(
        foreign.try_wait().expect("try_wait").is_none() && pid_alive(foreign_pid),
        "foreign listener MUST NOT receive any signal"
    );
    guard.track_child(foreign);

    // Clean shutdown of managed slots.
    for (key, slot) in [("gwr-stop-web", "web"), ("gwr-stop-api", "api")] {
        let (_, _, st) = submit_and_wait(
            &daemon,
            &me,
            key,
            names::MACHINE_SERVICE_STOP_V1,
            json!({
                "machine": "local/gwr-1",
                "slot": slot,
                "state_dir": state_str,
                "force_backend": "setsid"
            }),
        )
        .await;
        assert_eq!(st.state, TerminalKind::Succeeded);
        assert_eq!(st.output["stopped"], json!(true));
    }
    assert!(!pid_alive(pid_b));
    assert!(!pid_alive(api_pid));

    daemon.stop();
    let _ = started.thread.join();
}
