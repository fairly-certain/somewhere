#![allow(
    clippy::disallowed_methods,
    reason = "integration test exercises real local POSIX sh service actuator and background processes"
)]
//! GWR-1 integration tests for `machine.service.{ensure,inspect,stop,ready}.v1` over a real
//! local POSIX `sh` `Executor` and real background processes / TCP listeners.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sw_compute::{
    Allocation, Constraints, CoverageScope, ExecChunk, ExecSession, Executor, Factory, Instance,
    InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation, LifecycleAction,
    LookupContext, MachineState, ManualClock, OperationContext, PageCoverage, Persistence,
    Platform, ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId, RunReply,
    RunRequest,
};
use sw_conditions::{Holds, READY_V1};
use sw_core::{Composer, Daemon, DriverConfig, Open, driver};
use sw_family_machines::{Settings, register, service_verbs};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, ContextId, Disposition, DynamicFeed, EffectFuture, FoldSpec, Intent, IntentKey,
    KernelConfig, Observation, OperationState, Principal, ProviderClass, RngIds, SchemaDoc,
    TerminalKind, ViewDecl,
};

#[derive(Debug)]
struct LocalShellGuest {
    path_override: Option<String>,
    isolated_home: tempfile::TempDir,
}

impl Default for LocalShellGuest {
    fn default() -> Self {
        Self {
            path_override: None,
            isolated_home: tempfile::tempdir().expect("isolated home tempdir"),
        }
    }
}

impl Inventory for LocalShellGuest {
    fn observe<'a>(
        &'a self,
        _query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        Box::pin(async {
            Ok(InventoryPage {
                resources: vec![Resource {
                    id: ResourceId("res_svc1".into()),
                    name: "svc-1".into(),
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

use sw_kernel::CoverageStatus;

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
            cmd.env("HOME", self.isolated_home.path());
            cmd.env("XDG_CONFIG_HOME", self.isolated_home.path().join(".config"));
            cmd.env("XDG_RUNTIME_DIR", self.isolated_home.path().join("run"));
            if let Some(ref path) = self.path_override {
                cmd.env("PATH", path);
            }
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

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

async fn run_intent(
    daemon: &Daemon,
    me: &Principal,
    key: &str,
    cap: &str,
    args: Value,
    context: ContextId,
) -> sw_kernel::ResultRecorded {
    let mut changes = daemon.feed().changes();
    let submitted = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context,
        })
        .await
        .expect("submit");
    loop {
        if let Some(read) = daemon.operation(submitted.operation()).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return read.record.result.expect("result");
        }
        if changes.changed().await.is_err() {
            panic!("operation {key} did not settle");
        }
    }
}

fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("addr").port()
}

fn http_get_body(port: u16) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().ok()?,
        Duration::from_millis(200),
    )
    .ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .ok()?;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    Some(buf)
}

async fn wait_for_http_marker(
    ready: &tokio::net::TcpListener,
    port: u16,
    expected: &str,
    state_dir: &std::path::Path,
) {
    let _ = ready.accept().await.expect("ready handshake accept");
    for _ in 0..200 {
        if let Some(body) = http_get_body(port)
            && body.contains(expected)
        {
            return;
        }
        tokio::task::yield_now().await;
    }
    let log = std::fs::read_to_string(state_dir.join("web/web.log")).unwrap_or_default();
    let handle = std::fs::read_to_string(state_dir.join("web/state.json")).unwrap_or_default();
    panic!(
        "port {port} never returned HTTP 200 containing {expected:?}\nlog:\n{log}\nhandle:\n{handle}"
    );
}

fn pid_alive(pid: u64) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

fn register_claims_view(composer: &mut Composer) {
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: "claims".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new(service_verbs::ENSURE).expect("cap"),
        rows: "/claims".into(),
        updates: Vec::new(),
        resources: None,
        completeness: None,
        source: None,
        dynamic: Some(DynamicFeed {
            rows: "/claims".into(),
            subjects: Some("/claim_subjects".into()),
            principal_capabilities: Vec::new(),
        }),
        index: Some("/object_key".into()),
        partition: Default::default(),
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_verbs_replay_replace_stale_stop_foreign_port_and_ready() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("svc-state");
    let state_str = state_dir.display().to_string();

    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let guest = Arc::new(LocalShellGuest::default());
    let mut inst = Instance::new(
        InstanceId::new("local").expect("id"),
        &Factory {
            kind: ProviderKind::new("local").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: BTreeSet::new(),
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
            build: Arc::new(|_, _, _| unreachable!()),
        },
    );
    inst.inventory = Some(guest.clone());
    inst.executor = Some(guest);

    let mut composer = Composer::new();
    composer.instance(inst);
    register(
        &mut composer,
        &Settings {
            host: "local".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("register machines");
    register_claims_view(&mut composer);
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("swd.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(77)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // 1. Inspect absent slot returns state="absent", alive=false and NEVER creates state dirs.
    let ins0 = run_intent(
        &daemon,
        &me,
        "ins-0",
        service_verbs::INSPECT,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ins0.state, TerminalKind::Succeeded);
    assert_eq!(ins0.output["state"], json!("absent"));
    assert_eq!(ins0.output["alive"], json!(false));
    assert!(
        !state_dir.exists(),
        "read-only inspect MUST NOT create base_state_dir or slot_dir when absent"
    );

    // 2. Mandatory memory_max_bytes on setsid guest refuses cleanly (never runs unbounded).
    let mem_refused = run_intent(
        &daemon,
        &me,
        "ens-mem",
        service_verbs::ENSURE,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "argv": ["sh", "-c", "sleep 30"],
            "memory_max_bytes": 67108864,
            "memory_max_mandatory": true,
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(mem_refused.state, TerminalKind::Failed);
    assert_eq!(
        mem_refused.error.expect("err").reason.as_str(),
        "SW_SERVICE_CAPABILITY_UNSUPPORTED"
    );

    // 3. Start v1 HTTP server on an ephemeral port using python3 (returns 200 "MARKER_V1").
    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let port = free_tcp_port();
    let py_server = |marker: &str, ready_port: u16| {
        format!(
            "import http.server, socket, socketserver\nclass H(http.server.BaseHTTPRequestHandler):\n  def do_GET(self):\n    self.send_response(200); self.end_headers(); self.wfile.write(b'{marker}')\n  def log_message(self, *a): pass\nsocketserver.TCPServer.allow_reuse_address = True\nsrv = socketserver.TCPServer(('127.0.0.1', {port}), H)\ntry:\n  s = socket.create_connection(('127.0.0.1', {ready_port}), timeout=2)\n  s.close()\nexcept Exception:\n  pass\nsrv.serve_forever()\n"
        )
    };
    let ready1 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ready1");
    let ready1_port = ready1.local_addr().expect("ready1 addr").port();

    let ready_cmd = json!(["sh", "-c", "printf '{\"ok\":true,\"checked\":12}\\n'"]);
    let ens1 = run_intent(
        &daemon,
        &me,
        "ens-v1",
        service_verbs::ENSURE,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "argv": ["python3", "-c", py_server("MARKER_V1", ready1_port)],
            "ready_argv": ready_cmd,
            "env": {"PATH": host_path},
            "port": port,
            "request_id": "req-v1",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ens1.state, TerminalKind::Succeeded, "err={:?}", ens1.error);
    assert_eq!(ens1.output["action"], json!("started"));
    assert_eq!(ens1.output["supervision_backend"], json!("setsid"));
    assert_eq!(ens1.output["capabilities"]["offline_boot"], json!(false));
    let inv1 = ens1.output["invocation_id"]
        .as_str()
        .expect("inv1")
        .to_owned();
    let pid1 = ens1.output["pid"].as_u64().expect("pid1");
    let fence1 = ens1.output["fence"].as_u64().expect("fence1");
    assert_eq!(ens1.output["claims"][0]["type"], json!("serves"));
    wait_for_http_marker(&ready1, port, "MARKER_V1", &state_dir).await;

    // 4. Idempotent request_id replay returns the exact same invocation_id & PID (zero duplicate spawn).
    let replay = run_intent(
        &daemon,
        &me,
        "ens-v1-replay",
        service_verbs::ENSURE,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "argv": ["python3", "-c", py_server("MARKER_V1", ready1_port)],
            "ready_argv": ready_cmd,
            "env": {"PATH": host_path},
            "port": port,
            "request_id": "req-v1",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(replay.state, TerminalKind::Succeeded);
    assert_eq!(replay.output["action"], json!("replayed"));
    assert_eq!(replay.output["invocation_id"], json!(inv1));
    assert_eq!(replay.output["pid"], json!(pid1));

    // 5. Replace old launch_key while old server keeps returning HTTP 200 on `port`.
    let ready2 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ready2");
    let ready2_port = ready2.local_addr().expect("ready2 addr").port();
    let ens2 = run_intent(
        &daemon,
        &me,
        "ens-v2",
        service_verbs::ENSURE,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "argv": ["python3", "-c", py_server("MARKER_V2", ready2_port)],
            "ready_argv": ready_cmd,
            "env": {"PATH": host_path},
            "port": port,
            "request_id": "req-v2",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ens2.state, TerminalKind::Succeeded, "err={:?}", ens2.error);
    assert_eq!(ens2.output["action"], json!("replaced"));
    assert_eq!(ens2.output["replaced_invocation_id"], json!(inv1));
    let inv2 = ens2.output["invocation_id"]
        .as_str()
        .expect("inv2")
        .to_owned();
    let pid2 = ens2.output["pid"].as_u64().expect("pid2");
    let fence2 = ens2.output["fence"].as_u64().expect("fence2");
    assert_ne!(inv2, inv1);
    assert_ne!(pid2, pid1);
    assert!(
        fence2 > fence1,
        "slot Lease fences must strictly increase: {fence1} -> {fence2}"
    );
    wait_for_http_marker(&ready2, port, "MARKER_V2", &state_dir).await;

    // 6. Delayed stale stop (old expected_invocation AND stale fence) MUST leave v2 untouched!
    let stale_inv_stop = run_intent(
        &daemon,
        &me,
        "stop-stale-inv",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "expected_invocation": inv1,
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(stale_inv_stop.state, TerminalKind::Succeeded);
    assert_eq!(stale_inv_stop.output["stopped"], json!(false));
    assert_eq!(stale_inv_stop.output["outcome"], json!("stale_invocation"));
    assert_eq!(stale_inv_stop.output["current_invocation_id"], json!(inv2));
    assert!(
        pid_alive(pid2),
        "v2 must stay alive after stale-invocation stop"
    );

    let stale_fence_stop = run_intent(
        &daemon,
        &me,
        "stop-stale-fence",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "fence": fence1,
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(stale_fence_stop.state, TerminalKind::Succeeded);
    assert_eq!(stale_fence_stop.output["stopped"], json!(false));
    assert_eq!(stale_fence_stop.output["outcome"], json!("stale_fence"));
    assert!(pid_alive(pid2), "v2 must stay alive after stale-fence stop");

    // 7. Semantic readiness probe (`machine.service.ready.v1`) enforces host-daemon `claims` View
    //    `serves` approval: refuses arbitrary unapproved commands AND planted guest state.json
    //    without touching the guest, accepts byte-for-byte matching or omitted `argv`, parses JSON
    //    & emits `ready.v1` ConditionRow.
    let pwn_marker = dir.path().join("pwn-must-not-exist");
    let ready_pwn = run_intent(
        &daemon,
        &me,
        "ready-v2-pwn",
        service_verbs::READY,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "argv": ["sh", "-c", format!("touch {}", pwn_marker.display())]
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ready_pwn.state, TerminalKind::Failed);
    let pwn_err = ready_pwn.error.expect("pwn refused");
    assert_eq!(pwn_err.reason.as_str(), "SW_SERVICE_ACTUATOR_FAILED");
    assert!(
        !pwn_marker.exists(),
        "unapproved ready.v1 command must NEVER execute in the guest"
    );

    // Planted guest state.json on an un-ensured slot MUST NEVER be trusted by ready.v1!
    let planted_dir = state_dir.join("planted");
    std::fs::create_dir_all(&planted_dir).expect("mkdir planted");
    std::fs::write(
        planted_dir.join("state.json"),
        json!({
            "invocation_id": "inv_planted",
            "launch_key": "lk_planted",
            "request_id": "req_planted",
            "fence": 999,
            "pid": 1,
            "pgid": 0,
            "group_owned": false,
            "start_time": "1",
            "boot_id": "boot",
            "supervision_backend": "setsid",
            "unit_name": "",
            "state": "running",
            "ready_argv": ["sh", "-c", format!("touch {}", pwn_marker.display())]
        })
        .to_string(),
    )
    .expect("write planted");
    let ready_planted = run_intent(
        &daemon,
        &me,
        "ready-planted-pwn",
        service_verbs::READY,
        json!({
            "machine": "local/svc-1",
            "slot": "planted"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ready_planted.state, TerminalKind::Failed);
    assert_eq!(
        ready_planted
            .error
            .expect("planted refused")
            .reason
            .as_str(),
        "SW_SERVICE_ACTUATOR_FAILED"
    );
    assert!(
        !pwn_marker.exists(),
        "planted guest state.json must NEVER execute via ready.v1"
    );

    let ready_ok = run_intent(
        &daemon,
        &me,
        "ready-v2",
        service_verbs::READY,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "argv": ready_cmd
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        ready_ok.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ready_ok.error
    );
    assert_eq!(ready_ok.output["holds"], json!(true));
    assert_eq!(ready_ok.output["status"], json!("ready"));
    assert_eq!(ready_ok.output["parsed"]["checked"], json!(12));
    let cond = &ready_ok.output["conditions"][0];
    assert_eq!(cond["condition"]["type"], json!(READY_V1));
    assert_eq!(cond["holds"], json!(Holds::True));

    let ready_omitted = run_intent(
        &daemon,
        &me,
        "ready-v2-omitted",
        service_verbs::READY,
        json!({
            "machine": "local/svc-1",
            "slot": "web"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        ready_omitted.state,
        TerminalKind::Succeeded,
        "omitted argv must execute ensure.v1-approved ready_argv: {:?}",
        ready_omitted.error
    );
    assert_eq!(ready_omitted.output["holds"], json!(true));

    // 8. Real stop of v2 cleans up the owned process group and marks the daemon `serves` claim stopped.
    let stop_v2 = run_intent(
        &daemon,
        &me,
        "stop-v2",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "expected_invocation": inv2,
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(stop_v2.state, TerminalKind::Succeeded);
    assert_eq!(stop_v2.output["stopped"], json!(true));
    assert_eq!(stop_v2.output["boot_disabled"], json!(true));
    assert!(!pid_alive(pid2), "owned v2 process must be stopped");

    // Once stopped, `machine.service.ready.v1` MUST refuse immediately on the host!
    let ready_after_stop = run_intent(
        &daemon,
        &me,
        "ready-v2-after-stop",
        service_verbs::READY,
        json!({
            "machine": "local/svc-1",
            "slot": "web"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ready_after_stop.state, TerminalKind::Failed);
    assert_eq!(
        ready_after_stop
            .error
            .expect("stopped ready refused")
            .reason
            .as_str(),
        "SW_SERVICE_ACTUATOR_FAILED"
    );

    // 9. Foreign unowned listener on a declared port returns typed SW_SERVICE_PORT_CONFLICT with ZERO SIGKILL!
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

    let conflict = run_intent(
        &daemon,
        &me,
        "ens-foreign-conflict",
        service_verbs::ENSURE,
        json!({
            "machine": "local/svc-1",
            "slot": "api",
            "argv": ["sh", "-c", "sleep 30"],
            "port": foreign_port,
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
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
        "foreign listener MUST NOT receive SIGKILL"
    );
    let _ = foreign.kill();
    let _ = foreign.wait();

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_verbs_partition_contexts_escape_special_argv_and_handle_no_setsid_safely() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("svc-iso");
    let state_str = state_dir.display().to_string();

    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:30:00Z".parse().expect("ts"),
    ));
    let guest = Arc::new(LocalShellGuest::default());
    let mut inst = Instance::new(
        InstanceId::new("local").expect("id"),
        &Factory {
            kind: ProviderKind::new("local").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: BTreeSet::new(),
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
            build: Arc::new(|_, _, _| unreachable!()),
        },
    );
    inst.inventory = Some(guest.clone());
    inst.executor = Some(guest);

    let mut composer = Composer::new();
    composer.instance(inst);
    register(
        &mut composer,
        &Settings {
            host: "local".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("register machines");
    register_claims_view(&mut composer);
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("swd.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(88)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());

    // 1. Two non-default contexts targeting the SAME machine & slot ("web") MUST NOT collide.
    let ctx_a: ContextId = "personal".parse().expect("ctx_a");
    let ctx_b: ContextId = "acme".parse().expect("ctx_b");
    let ens_a = run_intent(
        &daemon,
        &me,
        "ctx-a-ens",
        service_verbs::ENSURE,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "argv": ["python3", "-c", "import time; time.sleep(60)"],
            "env": {"PATH": host_path},
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ctx_a.clone(),
    )
    .await;
    assert_eq!(
        ens_a.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ens_a.error
    );
    let pid_a = ens_a.output["pid"].as_u64().expect("pid_a");
    let inv_a = ens_a.output["invocation_id"]
        .as_str()
        .expect("inv_a")
        .to_owned();

    let ens_b = run_intent(
        &daemon,
        &me,
        "ctx-b-ens",
        service_verbs::ENSURE,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "argv": ["python3", "-c", "import time; time.sleep(60)"],
            "env": {"PATH": host_path},
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ctx_b.clone(),
    )
    .await;
    assert_eq!(
        ens_b.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ens_b.error
    );
    let pid_b = ens_b.output["pid"].as_u64().expect("pid_b");
    let inv_b = ens_b.output["invocation_id"]
        .as_str()
        .expect("inv_b")
        .to_owned();
    assert_ne!(pid_a, pid_b);
    assert_ne!(inv_a, inv_b);
    assert!(
        state_dir.join("ctx:personal:web/state.json").exists(),
        "context-partitioned state dir missing for personal"
    );
    assert!(
        state_dir.join("ctx:acme:web/state.json").exists(),
        "context-partitioned state dir missing for acme"
    );

    // Slot without ready_argv MUST refuse machine.service.ready.v1.
    let no_ready = run_intent(
        &daemon,
        &me,
        "ctx-a-no-ready",
        service_verbs::READY,
        json!({
            "machine": "local/svc-1",
            "slot": "web"
        }),
        ctx_a.clone(),
    )
    .await;
    assert_eq!(no_ready.state, TerminalKind::Failed);
    assert_eq!(
        no_ready.error.expect("err").reason.as_str(),
        "SW_SERVICE_ACTUATOR_FAILED"
    );

    // Stopping context A leaves context B running untouched!
    let stop_a = run_intent(
        &daemon,
        &me,
        "ctx-a-stop",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ctx_a,
    )
    .await;
    assert_eq!(stop_a.state, TerminalKind::Succeeded);
    assert_eq!(stop_a.output["stopped"], json!(true));
    assert!(!pid_alive(pid_a));
    assert!(
        pid_alive(pid_b),
        "context B service must remain alive after stopping context A"
    );

    let stop_b = run_intent(
        &daemon,
        &me,
        "ctx-b-stop",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ctx_b,
    )
    .await;
    assert_eq!(stop_b.state, TerminalKind::Succeeded);
    assert!(!pid_alive(pid_b));

    // 2. Special-character argv (`date +%s`, `${UNSET_VAR}`, quotes, spaces, newline) passes verbatim!
    let dump_file = dir.path().join("argv-dump.json");
    let esc_ready = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind esc_ready");
    let esc_ready_port = esc_ready.local_addr().expect("esc_ready addr").port();
    let tricky_args = vec![
        "date +%s".to_owned(),
        "${UNSET_VAR}".to_owned(),
        "it's \"quoted\" with spaces".to_owned(),
        "line1\nline2".to_owned(),
    ];
    let mut py_argv = vec![
        "python3".to_owned(),
        "-c".to_owned(),
        format!(
            "import json, socket, sys, time; open({:?}, 'w').write(json.dumps(sys.argv[1:])); s=socket.create_connection(('127.0.0.1', {esc_ready_port}), timeout=2); s.close(); time.sleep(60)",
            dump_file.display().to_string()
        ),
    ];
    py_argv.extend(tricky_args.clone());
    let ens_esc = run_intent(
        &daemon,
        &me,
        "esc-ens",
        service_verbs::ENSURE,
        json!({
            "machine": "local/svc-1",
            "slot": "escape",
            "argv": py_argv,
            "env": {"PATH": host_path, "UNSET_VAR": "SHOULD_NOT_EXPAND"},
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        ens_esc.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ens_esc.error
    );
    let _ = esc_ready.accept().await.expect("esc handshake");
    let raw = std::fs::read_to_string(&dump_file).expect("read dump_file");
    let observed: Vec<String> = serde_json::from_str(&raw).expect("parse dump_file");
    assert_eq!(
        observed, tricky_args,
        "argv with %, $, quotes, spaces, and newlines must survive wrapper verbatim"
    );
    let _ = run_intent(
        &daemon,
        &me,
        "esc-stop",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "escape",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;

    // 3. No-setsid fallback: truly hide `setsid` from the guest actuator's PATH; verify
    //    state.json records pgid=0 & group_owned=false, output omits pgid, and stop kills
    //    ONLY the child PID without signaling the parent process group!
    let bin_no_setsid = dir.path().join("bin-no-setsid");
    std::fs::create_dir_all(&bin_no_setsid).expect("mkdir bin_no_setsid");
    for tool in [
        "sh", "python3", "cat", "mkdir", "mv", "rm", "chmod", "kill", "ps", "ss", "wc", "sleep",
        "dirname", "basename", "env", "awk", "sed", "grep", "tr", "head", "tail", "stat", "id",
        "sort", "readlink",
    ] {
        for dir_cand in host_path.split(':') {
            let cand = std::path::Path::new(dir_cand).join(tool);
            if cand.exists() {
                let _ = std::os::unix::fs::symlink(&cand, bin_no_setsid.join(tool));
                break;
            }
        }
    }
    let no_setsid_path = bin_no_setsid.display().to_string();
    let ns_guest = Arc::new(LocalShellGuest {
        path_override: Some(no_setsid_path.clone()),
        ..LocalShellGuest::default()
    });
    let mut ns_inst = Instance::new(
        InstanceId::new("local").expect("id"),
        &Factory {
            kind: ProviderKind::new("local").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: BTreeSet::new(),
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
            build: Arc::new(|_, _, _| unreachable!()),
        },
    );
    ns_inst.inventory = Some(ns_guest.clone());
    ns_inst.executor = Some(ns_guest);
    let mut ns_composer = Composer::new();
    ns_composer.instance(ns_inst);
    register(
        &mut ns_composer,
        &Settings {
            host: "local".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("register machines");
    let ns_comp = ns_composer.compose(1).expect("compose");
    let ns_started = driver::open(
        &ns_comp,
        Open {
            path: &dir.path().join("forged-ns.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(89)),
            clock: Arc::new(ManualClock::new(
                "2026-11-28T01:40:00Z".parse().expect("ts"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open ns");
    let ns_daemon = ns_started.daemon.clone();
    let ns_me = Principal::Daemon(ns_daemon.info().id);
    let ens_ns = run_intent(
        &ns_daemon,
        &ns_me,
        "no-setsid-ens",
        service_verbs::ENSURE,
        json!({
            "machine": "local/svc-1",
            "slot": "nosetsid",
            "argv": ["sh", "-c", "sleep 60"],
            "env": {"PATH": no_setsid_path},
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        ens_ns.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ens_ns.error
    );
    let ns_pid = ens_ns.output["pid"].as_u64().expect("ns_pid");
    assert!(
        ens_ns.output.get("pgid").is_none() || ens_ns.output["pgid"].is_null(),
        "no-setsid launch must not advertise an owned pgid: {:?}",
        ens_ns.output
    );
    let ns_state_raw =
        std::fs::read_to_string(state_dir.join("nosetsid/state.json")).expect("state.json");
    let ns_state: Value = serde_json::from_str(&ns_state_raw).expect("parse state.json");
    assert_eq!(ns_state["pgid"], json!(0));
    assert_eq!(ns_state["group_owned"], json!(false));

    let stop_ns = run_intent(
        &ns_daemon,
        &ns_me,
        "no-setsid-stop",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "nosetsid",
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(stop_ns.state, TerminalKind::Succeeded);
    assert_eq!(
        stop_ns.output["stopped"],
        json!(true),
        "stop_ns={:?}\nstate={}\nlog={}",
        stop_ns.output,
        ns_state_raw,
        std::fs::read_to_string(state_dir.join("nosetsid/nosetsid.log")).unwrap_or_default()
    );
    assert!(!pid_alive(ns_pid));
    ns_daemon.stop();
    let _ = ns_started.thread.join();

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_stop_fails_with_stop_failed_when_systemd_unit_remains_active() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("svc-sd-stubborn");
    let state_str = state_dir.display().to_string();
    let fake_bin = dir.path().join("fake-bin");
    std::fs::create_dir_all(&fake_bin).expect("mkdir fake-bin");

    // Fake `systemctl` that reports a stubborn unit that refuses to stop or disable.
    let systemctl_path = fake_bin.join("systemctl");
    std::fs::write(
        &systemctl_path,
        r#"#!/bin/sh
case "$*" in
  *"show -p ActiveState"*) echo "active" ;;
  *"show -p MainPID"*) echo "12345" ;;
  *"is-enabled"*) echo "enabled" ;;
  *"is-active"*) exit 0 ;;
  *) exit 0 ;;
esac
"#,
    )
    .expect("write fake systemctl");
    std::fs::set_permissions(&systemctl_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake systemctl");

    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let custom_path = format!("{}:{host_path}", fake_bin.display());
    let guest = Arc::new(LocalShellGuest {
        path_override: Some(custom_path),
        ..LocalShellGuest::default()
    });
    let mut inst = Instance::new(
        InstanceId::new("local").expect("id"),
        &Factory {
            kind: ProviderKind::new("local").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: BTreeSet::new(),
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
            build: Arc::new(|_, _, _| unreachable!()),
        },
    );
    inst.inventory = Some(guest.clone());
    inst.executor = Some(guest);

    let mut composer = Composer::new();
    composer.instance(inst);
    register(
        &mut composer,
        &Settings {
            host: "local".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("register machines");
    register_claims_view(&mut composer);
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("forged-sd.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(93)),
            clock: Arc::new(ManualClock::new(
                "2026-11-28T01:50:00Z".parse().expect("ts"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open sd");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // Pre-seed a systemd-managed slot state.json.
    let slot_dir = state_dir.join("stubborn");
    std::fs::create_dir_all(&slot_dir).expect("mkdir stubborn");
    std::fs::write(
        slot_dir.join("state.json"),
        serde_json::to_string_pretty(&json!({
            "invocation_id": "inv_sd_1",
            "launch_key": "lk_sd_1",
            "request_id": "req_sd_1",
            "fence": 1,
            "pid": 12345,
            "pgid": 12345,
            "group_owned": true,
            "start_time": "100",
            "boot_id": "boot",
            "supervision_backend": "systemd",
            "unit_name": "sw-svc-stubborn.service",
            "state": "running"
        }))
        .expect("serialize state.json"),
    )
    .expect("write state.json");

    let stop_res = run_intent(
        &daemon,
        &me,
        "stop-stubborn-sd",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "stubborn",
            "grace_seconds": 1,
            "state_dir": state_str,
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        stop_res.state,
        TerminalKind::Failed,
        "stubborn systemd unit must fail stop rather than reporting stopped=true: {:?}",
        stop_res.output
    );
    assert_eq!(
        stop_res.error.expect("stop_failed error").reason.as_str(),
        "SW_SERVICE_STOP_FAILED"
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_verbs_isolate_same_kind_instances_fail_closed_on_missing_ensure_and_revoke_on_absent_stop()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_a = dir.path().join("state-a").display().to_string();
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T02:00:00Z".parse().expect("ts"),
    ));
    let guest = Arc::new(LocalShellGuest::default());
    let make_inst = |id: &str| {
        let mut inst = Instance::new(
            InstanceId::new(id).expect("id"),
            &Factory {
                kind: ProviderKind::new("local").expect("kind"),
                schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
                verbs: BTreeSet::new(),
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
                build: Arc::new(|_, _, _| unreachable!()),
            },
        );
        inst.inventory = Some(guest.clone());
        inst.executor = Some(guest.clone());
        inst
    };

    let mut composer = Composer::new();
    composer.instance(make_inst("local-a"));
    composer.instance(make_inst("local-b"));
    register(
        &mut composer,
        &Settings {
            host: "local-a".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("register machines");
    register_claims_view(&mut composer);
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("multi-inst.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(95)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());

    // Start slot `web` ONLY on `local-a/svc-1`.
    let ens_a = run_intent(
        &daemon,
        &me,
        "ens-a",
        service_verbs::ENSURE,
        json!({
            "machine": "local-a/svc-1",
            "slot": "web",
            "argv": ["sh", "-c", "sleep 60"],
            "ready_argv": ["sh", "-c", "printf '{\"ok\":true}\\n'"],
            "env": {"PATH": host_path},
            "state_dir": state_a,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        ens_a.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ens_a.error
    );
    let claims = ens_a.output["claims"].as_array().expect("claims");
    assert_eq!(claims[0]["subject"], json!("local-a/svc-1/slot/web"));
    assert_eq!(claims[0]["object"]["value"]["instance"], json!("local-a"));

    // 1. `ready` on `local-b/svc-1` MUST NOT see `local-a`'s `serves` claim!
    let ready_b = run_intent(
        &daemon,
        &me,
        "ready-b-isolated",
        service_verbs::READY,
        json!({
            "machine": "local-b/svc-1",
            "slot": "web"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ready_b.state, TerminalKind::Failed);
    assert_eq!(
        ready_b.error.expect("err").reason.as_str(),
        "SW_SERVICE_ACTUATOR_FAILED"
    );

    // 2. Remove state_dir out-of-band so `stop` observes `absent`: stop MUST still emit a
    //    `stopped` serves claim that revokes the prior running claim!
    let _ = std::fs::remove_dir_all(dir.path().join("state-a"));
    let stop_absent = run_intent(
        &daemon,
        &me,
        "stop-absent-revokes",
        service_verbs::STOP,
        json!({
            "machine": "local-a/svc-1",
            "slot": "web",
            "state_dir": state_a,
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(stop_absent.state, TerminalKind::Succeeded);
    assert_eq!(stop_absent.output["outcome"], json!("absent"));
    let stop_claims = stop_absent.output["claims"]
        .as_array()
        .expect("stop claims");
    assert_eq!(stop_claims.len(), 1);
    assert_eq!(stop_claims[0]["subject"], json!("local-a/svc-1/slot/web"));
    assert_eq!(stop_claims[0]["object"]["value"]["state"], json!("stopped"));
    assert_eq!(
        stop_claims[0]["object"]["value"]["instance"],
        json!("local-a")
    );

    // 3. Subsequent `ready` on `local-a/svc-1` MUST fail closed because the `absent` stop revoked the running claim!
    let ready_after_absent = run_intent(
        &daemon,
        &me,
        "ready-after-absent-stop",
        service_verbs::READY,
        json!({
            "machine": "local-a/svc-1",
            "slot": "web"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ready_after_absent.state, TerminalKind::Failed);
    assert_eq!(
        ready_after_absent.error.expect("err").reason.as_str(),
        "SW_SERVICE_ACTUATOR_FAILED"
    );

    // Kill the detached sleep process cleanly.
    if let Some(pid) = ens_a.output["pid"].as_u64() {
        let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
    }
    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn systemd_missing_handle_inspect_and_boot_enabled_stop_fail_closed() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("svc-sd-nohandle");
    let state_str = state_dir.display().to_string();
    let fake_bin = dir.path().join("fake-bin");
    std::fs::create_dir_all(&fake_bin).expect("mkdir fake-bin");

    // Fake `systemctl`: unit is inactive right now, STILL boot-enabled (`is-enabled` -> enabled).
    let systemctl_path = fake_bin.join("systemctl");
    std::fs::write(
        &systemctl_path,
        r#"#!/bin/sh
case "$*" in
  *"show -p LoadState"*) printf 'LoadState=loaded\nActiveState=inactive\nMainPID=0\n' ;;
  *"show -p ActiveState"*) echo "inactive" ;;
  *"show -p MainPID"*) echo "0" ;;
  *"is-enabled"*) echo "enabled" ;;
  *"is-active"*) exit 3 ;;
  *) exit 0 ;;
esac
"#,
    )
    .expect("write fake systemctl");
    std::fs::set_permissions(&systemctl_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake systemctl");

    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let custom_path = format!("{}:{host_path}", fake_bin.display());
    let guest = Arc::new(LocalShellGuest {
        path_override: Some(custom_path),
        ..LocalShellGuest::default()
    });
    let mut inst = Instance::new(
        InstanceId::new("local").expect("id"),
        &Factory {
            kind: ProviderKind::new("local").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: BTreeSet::new(),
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
            build: Arc::new(|_, _, _| unreachable!()),
        },
    );
    inst.inventory = Some(guest.clone());
    inst.executor = Some(guest);

    let mut composer = Composer::new();
    composer.instance(inst);
    register(
        &mut composer,
        &Settings {
            host: "local".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("register machines");
    register_claims_view(&mut composer);
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("forged-sd-nohandle.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(96)),
            clock: Arc::new(ManualClock::new(
                "2026-11-28T02:10:00Z".parse().expect("ts"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // 1. Even with NO `state.json` handle file, `inspect` detects `boot_enabled: true`!
    let ins = run_intent(
        &daemon,
        &me,
        "ins-sd-nohandle",
        service_verbs::INSPECT,
        json!({
            "machine": "local/svc-1",
            "slot": "ghost",
            "state_dir": state_str,
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ins.state, TerminalKind::Succeeded, "err={:?}", ins.error);
    assert_eq!(
        ins.output["boot_enabled"],
        json!(true),
        "inspect without handle file must report boot_enabled=true for enabled systemd unit"
    );

    // 2. `stop` without handle file MUST fail closed (`SW_SERVICE_STOP_FAILED`) while unit stays boot-enabled!
    let stop = run_intent(
        &daemon,
        &me,
        "stop-sd-nohandle-enabled",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "ghost",
            "grace_seconds": 1,
            "state_dir": state_str,
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        stop.state,
        TerminalKind::Failed,
        "stop must fail closed when systemd unit stays boot-enabled: {:?}",
        stop.output
    );
    assert_eq!(
        stop.error.expect("err").reason.as_str(),
        "SW_SERVICE_STOP_FAILED"
    );

    daemon.stop();
    let _ = started.thread.join();
}
