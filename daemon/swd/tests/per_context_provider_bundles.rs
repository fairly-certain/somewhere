//! End-to-end integration tests for per-`(bundle_id, ContextId)` compute provider bundle
//! isolation across `sw-extensions` and `swd`:
//!
//! 1. Two isolated Contexts (`personal` and `work`) configure two instances (`mockcloud-personal`
//!    and `mockcloud-work`) of the SAME installed provider bundle kind (`mockcloud`) declaring a
//!    brokered HTTPS destination (`cloud`, `account: "cloud_token"`).
//! 2. `personal` and `work` hold distinct `cloud_token` secrets via Context-scoped `secrets.toml`
//!    (`SecretReader::secret_in_context`), while `default` holds NO `cloud_token` secret.
//! 3. Composing and starting `swd` spawns TWO isolated provider bundle processes with distinct
//!    broker principals (`bundle:sw-kind-mockcloud@<sha>#ctx:personal` and `#ctx:work`),
//!    configures ONLY `mockcloud-personal` on `personal`'s process and ONLY `mockcloud-work` on
//!    `work`'s process, and injects each Context's own secret on brokered HTTP calls — with zero
//!    cross-talk and zero fallback to `default`.
//! 4. Re-opening from the persisted store and calling `extensions.restore(&daemon)` restores ONLY
//!    `personal` and `work` without spuriously starting `default`.
//! 5. Listing the same `instance_id` under two Contexts fails closed at config composition with
//!    `SW_CONFIG_VALIDATION_FAILED`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: installs temporary provider bundle and fake broker scripts under /tmp"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::json;
use sha2::Digest as _;
use sw_compute::{
    Allocation, Clock, Constraints, Factory, Instance, InventoryQuery, Isolation, Persistence,
    ProviderKind, SystemClock, Verb,
};
use sw_config::{Config, ContextConfig, InstanceSpec};
use sw_core::DriverConfig;
use sw_core::driver::{self, Open, Started};
use sw_extensions::{Extensions, ProcessKey, installed};
use sw_family_access::{Answer, Ask, SW_CONTEXT_BOUNDARY_VIOLATION};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityName, ContextId, Delegation, FoldSpec, Intent, IntentKey, KernelConfig, Principal,
    ProviderClass, RngIds, SchemaDoc, Submitted,
};
use sw_names as names;
use swd::SwdError;
use swd::readiness::Running;
use swd::serve::{Extras, Paths, compose_offline};

const BUNDLE_ID: &str = "sw-kind-mockcloud";
const KIND: &str = "mockcloud";

fn mockcloud_factory() -> Factory {
    Factory {
        kind: ProviderKind::new(KIND).expect("kind"),
        schema: SchemaDoc::parse(
            r#"{"type":"object","properties":{"tag":{"type":"string"}},"additionalProperties":false}"#,
        )
        .expect("schema"),
        verbs: [Verb::Inventory].into(),
        constraints: Constraints {
            architectures: vec!["amd64".into(), "arm64".into()],
            isolation: Isolation::Container,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(|factory, config, _deps| Ok(Instance::new(config.id.clone(), factory))),
    }
}

fn mockcloud_role() -> sw_bundle::Role {
    sw_bundle::Role {
        bundle: BUNDLE_ID.into(),
        version: "1.0.0".into(),
        publisher: "somewhere".into(),
        platforms: vec!["any".into()],
        narrowing: Default::default(),
        sockets: Vec::new(),
        ready: Vec::new(),
        economics: false,
        tty_attach: false,
        sealed: sw_bundle::Sealed {
            pointers: Vec::new(),
            pattern: ".".into(),
        },
        in_flight: 2,
        resources: Default::default(),
        destinations: vec![json!({
            "name": "cloud",
            "base": "https://cloud.example.invalid",
            "account": "cloud_token",
            "credential": "bearer",
        })],
    }
}

fn provider_script(manifest_digest: &str) -> String {
    format!(
        r#"#!/usr/bin/env python3
import json
import socket
import sys

BUNDLE_DIGEST = "{manifest_digest}"
BROKER_SOCKET = ""
CONFIGURED = []
OBSERVE_COUNT = 0

def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()

def fetch_broker():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(BROKER_SOCKET)
        s.sendall(b"GET /cloud/v1/whoami HTTP/1.1\r\nHost: broker\r\nConnection: close\r\n\r\n")
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
    finally:
        s.close()
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    body = raw.split("\r\n\r\n", 1)[1]
    return json.loads(body)

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    if req_id is None:
        continue
    method = msg.get("method", "")
    params = msg.get("params") or {{}}
    if method == "hello":
        BROKER_SOCKET = params.get("broker") or ""
        send({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "protocol": 2,
                "bundle": BUNDLE_DIGEST,
                "capabilities": [],
                "provider": {{"kind": "mockcloud", "verbs": ["inventory"]}},
            }},
        }})
    elif method == "probe":
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{"ready": True}}}})
    elif method == "instance.configure":
        inst = params.get("instance", "")
        if inst:
            CONFIGURED.append(inst)
        send({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}})
    elif method == "inventory.observe":
        OBSERVE_COUNT += 1
        inst = params.get("instance", "")
        reply = fetch_broker()
        send({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "resources": [{{
                    "id": f"{{inst}}-box",
                    "name": f"{{inst}}-box",
                    "generation": 1,
                    "state": "running",
                    "state_kind": "running",
                    "platform": {{"os": "linux", "arch": "amd64"}},
                    "memory_mib": 1024,
                    "actions": ["stop"],
                    "metadata": {{
                        "instance": inst,
                        "configured_in_process": ",".join(CONFIGURED),
                        "broker_socket": BROKER_SOCKET,
                        "broker_principal": reply.get("principal", ""),
                        "authorization": reply.get("header_value", ""),
                        "observe_count": str(OBSERVE_COUNT),
                    }},
                }}],
                "coverage": [{{
                    "scope": "inventory",
                    "status": "checked",
                    "complete": True,
                }}],
                "not_modified": False,
            }},
        }})
    else:
        send({{
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {{"code": -32601, "message": f"unknown method {{method}}"}},
        }})
"#
    )
}

fn fake_broker_script() -> &'static str {
    r#"#!/usr/bin/env python3
import json
import os
import queue
import socket
import sys
import threading

out_lock = threading.Lock()
pending_lock = threading.Lock()
pending = {}
next_id = 0

def send(obj):
    with out_lock:
        sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
        sys.stdout.flush()

def serve_listener(sock, principal, epoch):
    global next_id
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            break
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            first = data.decode("utf-8", errors="replace").split("\r\n", 1)[0]
            parts = first.split()
            method = parts[0] if parts else "GET"
            raw_path = parts[1] if len(parts) > 1 else "/"
            trimmed = raw_path.lstrip("/")
            if "/" in trimmed:
                dest, rest = trimmed.split("/", 1)
                rest = "/" + rest
            else:
                dest, rest = trimmed, "/"
            q = queue.Queue()
            with pending_lock:
                next_id += 1
                ask_id = next_id
                pending[ask_id] = q
            send({
                "ask": {
                    "id": ask_id,
                    "principal": principal,
                    "epoch": epoch,
                    "destination": dest,
                    "method": method,
                    "path": rest,
                }
            })
            verdict = q.get(timeout=10)
            if "allow" in verdict:
                allow = verdict["allow"]
                body = json.dumps({
                    "status": "allow",
                    "principal": principal,
                    "base": allow["base"],
                    "header_name": allow["header"][0],
                    "header_value": allow["header"][1],
                })
            else:
                ref = verdict.get("refuse", {})
                body = json.dumps({
                    "status": "refuse",
                    "principal": principal,
                    "reason": ref.get("reason", ""),
                    "message": ref.get("message", ""),
                })
            resp = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
                + body
            )
            conn.sendall(resp.encode("utf-8"))
        finally:
            conn.close()

send({"ready": {"version": 1}})
listeners = {}

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "open" in msg:
        o = msg["open"]
        path = o["path"]
        try:
            if os.path.exists(path):
                os.unlink(path)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.bind(path)
            sock.listen(16)
            listeners[o["listener"]] = sock
            t = threading.Thread(
                target=serve_listener,
                args=(sock, o["principal"], o["epoch"]),
                daemon=True,
            )
            t.start()
            send({"opened": {"listener": o["listener"]}})
        except Exception as exc:
            send({"opened": {"listener": o["listener"], "error": str(exc)}})
    elif "answer" in msg:
        a = msg["answer"]
        with pending_lock:
            q = pending.pop(a["id"], None)
        if q is not None:
            q.put(a["verdict"])
    elif "close" in msg:
        sock = listeners.pop(msg["close"]["listener"], None)
        if sock is not None:
            sock.close()
"#
}

#[derive(Default)]
struct CaptureExtras {
    extensions: Mutex<Option<Extensions>>,
    instances: Mutex<BTreeMap<String, Instance>>,
}

impl Extras for CaptureExtras {
    fn command(&self) -> &'static str {
        "swd-test"
    }

    fn configured(&self, instance: &Instance, _composer: &mut sw_core::Composer) {
        self.instances
            .lock()
            .expect("instances lock")
            .insert(instance.id.as_str().to_owned(), instance.clone());
    }

    fn extensions(&self, extensions: &Extensions) {
        *self.extensions.lock().expect("extensions lock") = Some(extensions.clone());
    }

    fn observe_accounts_at_start(&self) -> bool {
        false
    }

    fn follow_aws_session(&self, _configured: bool) -> bool {
        false
    }

    fn follow_vpn(&self, _configured: bool) -> bool {
        false
    }

    fn follow_mirrors(&self) -> bool {
        false
    }

    fn serve_web_proxy(&self) -> bool {
        false
    }

    fn vpn_family(&self) -> bool {
        false
    }
}

fn sha256(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn make_paths(home: &Path) -> Paths {
    let config_dir = home.join("config");
    let state_dir = home.join("state");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    Paths {
        home: home.to_path_buf(),
        config: config_dir.join("config.toml"),
        state: state_dir.clone(),
        store: state_dir.join("swd.db"),
        socket: state_dir.join("sw-api.sock"),
        control: None,
    }
}

fn install_mockcloud_bundle(bundles_dir: &Path) -> (String, PathBuf) {
    let dir = bundles_dir.join(BUNDLE_ID);
    sw_bundle::serve::write_manifest(&mockcloud_factory(), &mockcloud_role(), &dir)
        .expect("write manifest");
    let manifest_text = std::fs::read_to_string(dir.join("manifest.json")).expect("manifest.json");
    let manifest_digest =
        sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("manifest digest");
    let script = provider_script(&manifest_digest.to_string());
    let executable = dir.join("mockcloud");
    std::fs::write(&executable, &script).expect("write executable");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let exec_sha = sha256(script.as_bytes());
    std::fs::write(
        dir.join(installed::INSTALL),
        json!({
            "executable": "mockcloud",
            "executable_sha256": exec_sha,
            "trust": "trusted",
        })
        .to_string(),
    )
    .expect("install.json");
    (exec_sha, dir)
}

fn write_fake_broker_script(dir: &Path) -> PathBuf {
    let path = dir.join("fake-broker.py");
    std::fs::write(&path, fake_broker_script()).expect("write fake broker");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    path
}

fn policy() -> Policy {
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped layer"),
            Layer::parse(
                "policy.yaml",
                r#"layer: user
version: 1
statements:
  - {id: daemon-grants-bundles, when: {principal: 'dmn_*', action: 'access.grant.v1'}, effect: allow}
  - {id: test-allow-reads-and-grants, when: {action: ['inventory.observe.v1', 'access.grant.v1', 'access.revoke.v1', 'kernel.delegation.grant.v1']}, effect: allow}
"#,
            )
            .expect("user layer"),
        ],
        ceilings: BTreeMap::from([(
            "all".into(),
            Layer::parse(
                "ceiling.yaml",
                "layer: ceiling\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
            )
            .expect("ceiling layer"),
        )]),
        saved: Saved::new(
            "approvals",
            ["*@*", "agent:test/*"]
                .into_iter()
                .flat_map(|principal| {
                    [
                        "kernel.module.*",
                        "kernel.delegation.*",
                        "access.*",
                        "machine.*",
                        "inventory.*",
                    ]
                    .into_iter()
                    .map(move |action| SavedPattern {
                        scope: LayerName::User,
                        principal: principal.into(),
                        action: action.into(),
                        resources: vec!["*".into()],
                        context: Default::default(),
                    })
                })
                .collect(),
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

async fn submit_and_settle(
    daemon: &sw_core::Daemon,
    principal: Principal,
    delegation: Option<Delegation>,
    context: ContextId,
    key: &str,
    capability: &str,
    arguments: serde_json::Value,
) -> sw_kernel::Operation {
    let intent = Intent {
        principal,
        delegation,
        parent: None,
        key: IntentKey::new(key.to_owned()).expect("key"),
        capability: CapabilityName::new(capability).expect("capability"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context,
    };
    let op_id = match daemon.submit(intent).await.expect("submit") {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("intent {key} ({capability}) was not accepted: {other:?}"),
    };
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        if let Some(read) = daemon.operation(op_id).await.expect("operation read")
            && read.record.settled()
        {
            return read.record;
        }
        assert!(
            changes.changed().await.is_ok(),
            "daemon feed closed before {op_id} ({key}) settled"
        );
    }
}

async fn grant_test_delegation(daemon: &sw_core::Daemon, key: &str) -> Delegation {
    let person: Principal = "alice@workstation".parse().expect("person");
    let expires = "2099-01-01T00:00:00Z"
        .parse::<jiff::Timestamp>()
        .expect("ts");
    let intent = Intent {
        principal: person.clone(),
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).expect("key"),
        capability: CapabilityName::new(sw_kernel::delegation::GRANT).expect("capability"),
        arguments: json!({
            "run": "agent:test/run-1",
            "ceiling": "all",
            "expires": expires.to_string(),
        }),
        expires: None,
        preconditions: Vec::new(),
        context: ContextId::default(),
    };
    let submitted = daemon
        .submit(intent)
        .await
        .expect("submit delegation grant");
    let op_id = match submitted {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        Submitted::Asked { operation, .. } => {
            daemon
                .deliver(
                    operation,
                    sw_kernel::OperationIntent::Answer {
                        key: IntentKey::new(format!("ans-{key}")).expect("answer key"),
                        reply: Some(sw_kernel::Reply::Once),
                        code: None,
                    },
                    person.clone(),
                )
                .await
                .expect("answer delegation ask");
            operation
        }
        other => panic!("delegation grant {key} was not accepted: {other:?}"),
    };
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        if let Some(read) = daemon.operation(op_id).await.expect("operation read")
            && let Some(&granted_by) = read.record.decisions.first()
            && let Ok(grant) = daemon.grant(granted_by).await
            && grant.at.holds()
        {
            return grant.delegation;
        }
        assert!(
            changes.changed().await.is_ok(),
            "daemon feed closed before delegation grant {op_id} held"
        );
    }
}

async fn wait_for_provider_keys(
    daemon: &sw_core::Daemon,
    extensions: &Extensions,
    expected: &[ProcessKey],
) {
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        let keys = extensions.modules().process_keys();
        if expected.iter().all(|k| keys.contains(k)) {
            return;
        }
        if let Ok(page) = daemon
            .view(sw_kernel::ViewRequest {
                view: "modules".into(),
                ..Default::default()
            })
            .await
            && let Some(failed) = page.rows.iter().find(|r| {
                r["bundle"].as_str() == Some(BUNDLE_ID) && r["state"].as_str() == Some("failed")
            })
        {
            panic!("provider bundle failed to start: {failed}");
        }
        assert!(
            changes.changed().await.is_ok(),
            "daemon feed closed before expected provider keys started: {keys:?}"
        );
    }
}

#[test]
fn shared_provider_instance_across_contexts_fails_closed() {
    let home = tempfile::Builder::new()
        .prefix("sw-ctx-dup-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let paths = make_paths(home.path());
    let mut config = Config::default();
    config.contexts.insert(
        "personal".into(),
        ContextConfig {
            providers: vec!["shared-cloud".into()],
            ..ContextConfig::default()
        },
    );
    config.contexts.insert(
        "work".into(),
        ContextConfig {
            providers: vec!["shared-cloud".into()],
            ..ContextConfig::default()
        },
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let extras = CaptureExtras::default();
    let err = compose_offline(
        &extras,
        &clock,
        &config,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect_err("shared provider instance across contexts must fail closed");
    match err {
        SwdError::Config { reason, message } => {
            assert_eq!(reason, "SW_CONFIG_VALIDATION_FAILED");
            assert!(message.contains("shared-cloud"), "{message}");
            assert!(message.contains("personal"), "{message}");
            assert!(message.contains("work"), "{message}");
        }
        other => panic!("expected SwdError::Config, got {other:?}"),
    }
}

#[test]
fn whitespace_padded_provider_id_in_context_fails_closed() {
    let home = tempfile::Builder::new()
        .prefix("sw-ctx-ws-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let paths = make_paths(home.path());
    let mut config = Config::default();
    config.contexts.insert(
        "work".into(),
        ContextConfig {
            providers: vec![" mockcloud-work ".into()],
            ..ContextConfig::default()
        },
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let extras = CaptureExtras::default();
    let err = compose_offline(
        &extras,
        &clock,
        &config,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect_err("whitespace-padded provider ID must fail closed");
    match err {
        SwdError::Config { reason, message } => {
            assert_eq!(reason, "SW_CONFIG_VALIDATION_FAILED");
            assert!(message.contains("mockcloud-work"), "{message}");
        }
        other => panic!("expected SwdError::Config, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_contexts_isolate_provider_bundle_processes_instances_and_broker_secrets() {
    let home = tempfile::Builder::new()
        .prefix("sw-ctx-p-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let paths = make_paths(home.path());
    let config_dir = paths.config.parent().expect("config dir");
    let bundles_dir = config_dir.join("bundles");
    std::fs::create_dir_all(&bundles_dir).expect("bundles dir");

    let (exec_sha, bundle_dir) = install_mockcloud_bundle(&bundles_dir);
    let installed_rec = installed::read(&bundle_dir).expect("read installed bundle");
    let bundle_gen = installed_rec.generation;

    // Configure fake broker via access.yaml so Brokered drives the real sw-broker protocol.
    let broker_bin = write_fake_broker_script(home.path());
    std::fs::write(
        config_dir.join("access.yaml"),
        format!("broker: {}\n", broker_bin.display()),
    )
    .expect("access.yaml");

    // Configure Context-scoped secrets via secrets.toml (personal + work only; NO default secret!).
    let personal_env = home.path().join("personal.env");
    let work_env = home.path().join("work.env");
    std::fs::write(&personal_env, "CLOUD_TOKEN=personal-secret-999\n").expect("personal.env");
    std::fs::write(&work_env, "CLOUD_TOKEN=work-secret-777\n").expect("work.env");
    std::fs::set_permissions(&personal_env, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    std::fs::set_permissions(&work_env, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let secrets_toml = format!(
        r#"[contexts.personal.providers.env]
kind = "env-file"
path = "{}"

[contexts.personal.bindings.cloud_token]
provider = "env"
item = "CLOUD_TOKEN"

[contexts.work.providers.env]
kind = "env-file"
path = "{}"

[contexts.work.bindings.cloud_token]
provider = "env"
item = "CLOUD_TOKEN"
"#,
        personal_env.display(),
        work_env.display(),
    );
    let secrets_path = config_dir.join("secrets.toml");
    std::fs::write(&secrets_path, secrets_toml).expect("secrets.toml");
    std::fs::set_permissions(&secrets_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    let mut config = Config::default();
    config.instances.push(InstanceSpec {
        id: "mockcloud-personal".into(),
        kind: KIND.into(),
        configuration: json!({"tag": "personal"}),
        placement: Default::default(),
    });
    config.instances.push(InstanceSpec {
        id: "mockcloud-work".into(),
        kind: KIND.into(),
        configuration: json!({"tag": "work"}),
        placement: Default::default(),
    });
    config.contexts.insert(
        "personal".into(),
        ContextConfig {
            providers: vec!["mockcloud-personal".into()],
            destinations: vec!["cloud".into()],
            ..ContextConfig::default()
        },
    );
    config.contexts.insert(
        "work".into(),
        ContextConfig {
            providers: vec!["mockcloud-work".into()],
            destinations: vec!["cloud".into()],
            ..ContextConfig::default()
        },
    );

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let extras = CaptureExtras::default();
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
    .expect("compose_offline");
    let extensions = extras
        .extensions
        .lock()
        .expect("extensions lock")
        .clone()
        .expect("extensions registered");
    let brokered = composed.brokered.clone().expect("brokered active");

    let Started { daemon, thread, .. } = driver::open(
        &composed.composition,
        Open {
            path: &paths.store,
            policy: policy(),
            kernel: KernelConfig {
                bundles: composed.composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composed.composition.registry, "ctx-provider-test")
                        .expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(42)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("driver open");

    let broker_task = tokio::spawn(brokered.clone().run(daemon.clone()));
    extensions.start_providers(&daemon).await;

    let personal: ContextId = "personal".parse().expect("personal");
    let work: ContextId = "work".parse().expect("work");
    let key_personal = ProcessKey::scoped(bundle_gen, personal.clone(), None);
    let key_work = ProcessKey::scoped(bundle_gen, work.clone(), None);

    wait_for_provider_keys(
        &daemon,
        &extensions,
        &[key_personal.clone(), key_work.clone()],
    )
    .await;

    // 1. Verify TWO isolated processes were spawned (personal + work) and ZERO in default.
    let keys = extensions.modules().process_keys();
    assert!(
        keys.contains(&key_personal),
        "missing personal key: {keys:?}"
    );
    assert!(keys.contains(&key_work), "missing work key: {keys:?}");
    assert!(
        !keys.iter().any(|k| {
            k.digest == bundle_gen && k.context.as_ref().is_none_or(ContextId::is_default)
        }),
        "default context process must NOT be spawned when all instances are Context-owned: {keys:?}"
    );

    let expected_personal_principal = format!("bundle:{BUNDLE_ID}@{exec_sha}#ctx:personal");
    let expected_work_principal = format!("bundle:{BUNDLE_ID}@{exec_sha}#ctx:work");
    assert_eq!(
        extensions.modules().process_principal(&key_personal),
        Some(expected_personal_principal.clone())
    );
    assert_eq!(
        extensions.modules().process_principal(&key_work),
        Some(expected_work_principal.clone())
    );

    let supervision = extensions.modules().supervision();
    assert!(
        supervision.contains_key(&format!("{BUNDLE_ID}#ctx:personal")),
        "missing personal supervision entry: {supervision:?}"
    );
    assert!(
        supervision.contains_key(&format!("{BUNDLE_ID}#ctx:work")),
        "missing work supervision entry: {supervision:?}"
    );

    // 2. Call Inventory::observe on EACH instance and verify process isolation + secret routing.
    let instances = extras.instances.lock().expect("instances lock").clone();
    let inv_personal = instances
        .get("mockcloud-personal")
        .and_then(|i| i.inventory.clone())
        .expect("personal inventory");
    let inv_work = instances
        .get("mockcloud-work")
        .and_then(|i| i.inventory.clone())
        .expect("work inventory");

    let page_personal = inv_personal
        .observe(InventoryQuery::default())
        .await
        .expect("personal observe");
    let page_work = inv_work
        .observe(InventoryQuery::default())
        .await
        .expect("work observe");

    let meta_personal = &page_personal.resources[0].metadata;
    let meta_work = &page_work.resources[0].metadata;

    assert_eq!(
        meta_personal
            .get("configured_in_process")
            .map(String::as_str),
        Some("mockcloud-personal"),
        "personal process must configure ONLY mockcloud-personal: {meta_personal:?}"
    );
    assert_eq!(
        meta_work.get("configured_in_process").map(String::as_str),
        Some("mockcloud-work"),
        "work process must configure ONLY mockcloud-work: {meta_work:?}"
    );
    assert_ne!(
        meta_personal.get("broker_socket"),
        meta_work.get("broker_socket"),
        "each Context process must have its own private broker socket"
    );
    assert_eq!(
        meta_personal.get("broker_principal").map(String::as_str),
        Some(expected_personal_principal.as_str()),
    );
    assert_eq!(
        meta_work.get("broker_principal").map(String::as_str),
        Some(expected_work_principal.as_str()),
    );
    assert_eq!(
        meta_personal.get("authorization").map(String::as_str),
        Some("Bearer personal-secret-999"),
        "personal instance must receive personal's secret: {meta_personal:?}"
    );
    assert_eq!(
        meta_work.get("authorization").map(String::as_str),
        Some("Bearer work-secret-777"),
        "work instance must receive work's secret: {meta_work:?}"
    );

    // 3. Cross-context broker ask must fail closed with SW_CONTEXT_BOUNDARY_VIOLATION.
    let cross_ask = Ask {
        principal: expected_personal_principal,
        epoch: "any".into(),
        destination: "cloud".into(),
        method: "GET".into(),
        path: "/v1/whoami".into(),
    };
    match brokered.decide_in_context(&work, &cross_ask).await {
        Answer::Refuse { reason, .. } => {
            assert_eq!(reason, SW_CONTEXT_BOUNDARY_VIOLATION);
        }
        other => panic!("expected SW_CONTEXT_BOUNDARY_VIOLATION across contexts, got {other:?}"),
    }
    match brokered
        .decide_in_context(&ContextId::default(), &cross_ask)
        .await
    {
        Answer::Refuse { reason, .. } => {
            assert_eq!(reason, SW_CONTEXT_BOUNDARY_VIOLATION);
        }
        other => panic!("expected SW_CONTEXT_BOUNDARY_VIOLATION from default, got {other:?}"),
    }

    // 3b. End-to-end capability dispatch context boundary enforcement:
    //     - `inventory.observe.v1` targeting `mockcloud-work` from `personal` MUST be refused
    //       with SW_CONTEXT_BOUNDARY_VIOLATION with 0 calls reaching `work`'s bundle process.
    //     - Delegated `default`-context calls targeting `mockcloud-work` or `#ctx:work` grants
    //       MUST also be refused with SW_CONTEXT_BOUNDARY_VIOLATION.
    //     - `work`-context and non-delegated daemon `default`-context `inventory.observe.v1`
    //       MUST succeed.
    let before_work_calls: u64 = meta_work
        .get("observe_count")
        .and_then(|s| s.parse().ok())
        .expect("work observe_count");
    let person: Principal = "alice@workstation".parse().expect("person");
    let cross_inv = submit_and_settle(
        &daemon,
        person.clone(),
        None,
        personal.clone(),
        "cross-inv-personal-to-work",
        names::INVENTORY_OBSERVE_V1,
        json!({"instance": "mockcloud-work"}),
    )
    .await;
    assert_eq!(cross_inv.state.as_str(), "failed", "{cross_inv:?}");
    assert_eq!(
        cross_inv
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| e.reason.as_str()),
        Some("SW_CONTEXT_BOUNDARY_VIOLATION"),
        "cross-context inventory.observe.v1 must fail with SW_CONTEXT_BOUNDARY_VIOLATION: {cross_inv:?}"
    );

    let delegation = grant_test_delegation(&daemon, "deleg-test-1").await;
    let agent: Principal = "agent:test/run-1".parse().expect("agent");
    let deleg_inv = submit_and_settle(
        &daemon,
        agent.clone(),
        Some(delegation.clone()),
        ContextId::default(),
        "deleg-default-inv-work",
        names::INVENTORY_OBSERVE_V1,
        json!({"instance": "mockcloud-work"}),
    )
    .await;
    assert_eq!(deleg_inv.state.as_str(), "failed", "{deleg_inv:?}");
    assert_eq!(
        deleg_inv
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| e.reason.as_str()),
        Some("SW_CONTEXT_BOUNDARY_VIOLATION"),
        "delegated default-context inventory.observe.v1 must fail with SW_CONTEXT_BOUNDARY_VIOLATION: {deleg_inv:?}"
    );

    let deleg_grant = submit_and_settle(
        &daemon,
        agent,
        Some(delegation),
        ContextId::default(),
        "deleg-default-grant-work",
        names::ACCESS_GRANT_V1,
        json!({"principal": expected_work_principal, "destination": "cloud"}),
    )
    .await;
    assert_eq!(deleg_grant.state.as_str(), "failed", "{deleg_grant:?}");
    assert_eq!(
        deleg_grant
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| e.reason.as_str()),
        Some("SW_CONTEXT_BOUNDARY_VIOLATION"),
        "delegated default-context access.grant.v1 for #ctx:work principal must fail: {deleg_grant:?}"
    );

    // Same-context (`work`) inventory.observe.v1 succeeds AND proves exactly +1 call reached
    // work's process (0 from the two refused calls above!).
    let work_inv = submit_and_settle(
        &daemon,
        person,
        None,
        work.clone(),
        "same-ctx-inv-work",
        names::INVENTORY_OBSERVE_V1,
        json!({"instance": "mockcloud-work"}),
    )
    .await;
    assert_eq!(work_inv.state.as_str(), "succeeded", "{work_inv:?}");
    let after_work_page = inv_work
        .observe(InventoryQuery::default())
        .await
        .expect("work observe after");
    let after_work_calls: u64 = after_work_page.resources[0]
        .metadata
        .get("observe_count")
        .and_then(|s| s.parse().ok())
        .expect("work observe_count after");
    assert_eq!(
        after_work_calls,
        before_work_calls + 2,
        "expected only work_inv (+1) and direct probe (+1) to reach work's process; refused cross-context calls must hit 0 times"
    );

    // Non-delegated daemon call in `default` context succeeds (supports start reads / polls).
    let daemon_principal = Principal::Daemon(daemon.info().id);
    let daemon_inv = submit_and_settle(
        &daemon,
        daemon_principal.clone(),
        None,
        ContextId::default(),
        "daemon-default-inv-work",
        names::INVENTORY_OBSERVE_V1,
        json!({"instance": "mockcloud-work"}),
    )
    .await;
    assert_eq!(daemon_inv.state.as_str(), "succeeded", "{daemon_inv:?}");

    // 3c. Starting a pure provider bundle in an unconfigured context (`default`) MUST fail
    //     closed with SW_PROVIDER_CONFIGURATION and spawn 0 default processes.
    let unconfigured_start = submit_and_settle(
        &daemon,
        daemon_principal.clone(),
        None,
        ContextId::default(),
        "start-unconfigured-default",
        sw_kernel::bundle::START,
        json!({"bundle": BUNDLE_ID}),
    )
    .await;
    assert_eq!(
        unconfigured_start.state.as_str(),
        "failed",
        "{unconfigured_start:?}"
    );
    assert_eq!(
        unconfigured_start
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| e.reason.as_str()),
        Some("SW_PROVIDER_CONFIGURATION"),
        "{unconfigured_start:?}"
    );
    assert!(
        !extensions.modules().process_keys().iter().any(|k| {
            k.digest == bundle_gen && k.context.as_ref().is_none_or(ContextId::is_default)
        }),
        "unconfigured default start must not spawn any default process"
    );

    // 3d. Stopping `sw-kind-mockcloud` in `personal` MUST stop ONLY `personal`'s process,
    //     leaving `work`'s process running and the `modules` View row `ready`.
    let stop_personal = submit_and_settle(
        &daemon,
        daemon_principal.clone(),
        None,
        personal.clone(),
        "stop-personal-only",
        sw_kernel::bundle::STOP,
        json!({"bundle": BUNDLE_ID}),
    )
    .await;
    assert_eq!(
        stop_personal.state.as_str(),
        "succeeded",
        "{stop_personal:?}"
    );
    let keys_after_stop = extensions.modules().process_keys();
    assert!(
        !keys_after_stop.contains(&key_personal),
        "personal process should be stopped: {keys_after_stop:?}"
    );
    assert!(
        keys_after_stop.contains(&key_work),
        "work process must remain live after personal stop: {keys_after_stop:?}"
    );
    let modules_view = daemon
        .view(sw_kernel::ViewRequest {
            view: "modules".into(),
            ..Default::default()
        })
        .await
        .expect("modules view");
    let mod_row = modules_view
        .rows
        .iter()
        .find(|r| r["bundle"].as_str() == Some(BUNDLE_ID))
        .expect("bundle row");
    assert_eq!(
        mod_row["state"].as_str(),
        Some("ready"),
        "bundle row must stay ready while work context still serves: {mod_row}"
    );
    inv_work
        .observe(InventoryQuery::default())
        .await
        .expect("work instance must still serve after personal stop");

    // Re-start personal before shutdown so the restart/restore test below verifies both contexts.
    let restart_personal = submit_and_settle(
        &daemon,
        daemon_principal,
        None,
        personal.clone(),
        "restart-personal",
        sw_kernel::bundle::START,
        json!({"bundle": BUNDLE_ID}),
    )
    .await;
    assert_eq!(
        restart_personal.state.as_str(),
        "succeeded",
        "{restart_personal:?}"
    );
    assert!(extensions.modules().process_keys().contains(&key_personal));

    broker_task.abort();
    daemon.stop();
    let _ = thread.join();
    drop(daemon);
    drop(extensions);
    drop(composed);

    // 4. Re-open from the persisted store and verify `extensions.restore(&daemon)` restores ONLY
    //    `personal` and `work` without spuriously spawning a `default` process!
    let extras2 = CaptureExtras::default();
    let clock2: Arc<dyn Clock> = Arc::new(SystemClock);
    let composed2 = compose_offline(
        &extras2,
        &clock2,
        &config,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect("second compose_offline");
    let extensions2 = extras2
        .extensions
        .lock()
        .expect("extensions2 lock")
        .clone()
        .expect("extensions2");
    let brokered2 = composed2.brokered.clone().expect("brokered2");
    let Started {
        daemon: daemon2,
        thread: thread2,
        ..
    } = driver::open(
        &composed2.composition,
        Open {
            path: &paths.store,
            policy: policy(),
            kernel: KernelConfig {
                bundles: composed2.composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composed2.composition.registry, "ctx-provider-test")
                        .expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(43)),
            clock: clock2,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("second driver open");
    let broker_task2 = tokio::spawn(brokered2.run(daemon2.clone()));
    extensions2.restore(&daemon2).await;

    wait_for_provider_keys(
        &daemon2,
        &extensions2,
        &[key_personal.clone(), key_work.clone()],
    )
    .await;
    let restored_keys = extensions2.modules().process_keys();
    assert!(restored_keys.contains(&key_personal), "{restored_keys:?}");
    assert!(restored_keys.contains(&key_work), "{restored_keys:?}");
    assert!(
        !restored_keys.iter().any(|k| {
            k.digest == bundle_gen && k.context.as_ref().is_none_or(ContextId::is_default)
        }),
        "restore must NOT spawn default context process: {restored_keys:?}"
    );
    broker_task2.abort();
    daemon2.stop();
    let _ = thread2.join();
}
