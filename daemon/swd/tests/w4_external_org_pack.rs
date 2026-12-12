//! Wave 4 Slice 4B end-to-end proof: stock `swd` (with zero compiled-in org-specific
//! families) loads an out-of-tree Bundle Protocol 2 subprocess pack and serves:
//!   1. A declarative `FoldSpec` View populated by an observation capability,
//!   2. `tickets.resolve.v1` via `TicketRole`,
//!   3. Universal `pipelines.observe.v1` + `"pipelines"` View via `CodeRole`,
//!   4. A planning capability that reads both the pack's declarative View and core's
//!      `"pipelines"` View via Bundle Protocol 2 `host.view` callbacks.
//!
//! Behaviour:
//! - When `SOMEWHERE_EXTERNAL_PACK_DIR` is set, this test NEVER returns early: missing
//!   directories, missing `./cmd/*/main.go`, or an unavailable `systemd --user` scope all
//!   fail loudly via assertion/panic.
//! - When `SOMEWHERE_EXTERNAL_PACK_DIR` is unset, this test builds and installs a
//!   self-contained synthetic Bundle Protocol 2 org-pack in a `tempdir` and exercises
//!   every mechanism above against stock `swd` (skipping only if `systemd --user` is
//!   absent on the host and `SOMEWHERE_ALLOW_NO_SYSTEMD_SCOPE=1`).
#![allow(
    clippy::disallowed_methods,
    reason = "integration test builds out-of-tree org pack into a tempdir and serves local HTTP mocks"
)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use axum::Router;
use axum::extract::Path as AxumPath;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{Clock, SystemClock};
use sw_core::driver::{self, Open, Started};
use sw_core::{Composer, DriverConfig};
use sw_extensions::confine::Confine;
use sw_extensions::installed;
use sw_extensions::{RuntimeConfig, Settings};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, ContextId, Intent, IntentKey, KernelConfig, OperationState, Principal, RngIds,
    TerminalKind, ViewRequest,
};
use swd::config::Config;
use swd::pipelines;
use swd::tickets::{self, TicketSettings};
use tokio::net::TcpListener;

const EXTERNAL_PACK_DIR_ENV: &str = "SOMEWHERE_EXTERNAL_PACK_DIR";
const SYNTHETIC_BUNDLE: &str = "acme-pack";

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn kill_group(pid: u32) {
    if pid <= 1 {
        return;
    }
    let _ = Command::new("kill")
        .args(["-9", "--", &format!("-{pid}")])
        .status();
}

fn allow_all_policy() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"w4-external-org-pack"}"#).expect("digest"),
    }
}

fn discover_pack_cmd(pack_repo: &Path) -> Option<String> {
    let cmd_dir = pack_repo.join("cmd");
    let mut entries: Vec<(String, PathBuf)> = std::fs::read_dir(&cmd_dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let main = e.path().join("main.go");
            if main.is_file() {
                Some((e.file_name().into_string().ok()?, main))
            } else {
                None
            }
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some((name, _)) = entries.iter().find(|(_, main)| {
        std::fs::read_to_string(main)
            .map(|text| text.contains("print-manifest"))
            .unwrap_or(false)
    }) {
        return Some(format!("./cmd/{name}"));
    }
    entries
        .into_iter()
        .next()
        .map(|(name, _)| format!("./cmd/{name}"))
}

#[derive(Clone)]
struct MockUpstreamConfig {
    env_name: String,
    namespace: String,
    app: String,
    ticket: String,
}

async fn mock_env_nspaces(
    axum::extract::State(cfg): axum::extract::State<MockUpstreamConfig>,
) -> Response {
    (
        StatusCode::OK,
        axum::Json(json!({
            cfg.env_name: [cfg.namespace]
        })),
    )
        .into_response()
}

async fn mock_env_services(
    axum::extract::State(cfg): axum::extract::State<MockUpstreamConfig>,
    AxumPath(env): AxumPath<String>,
) -> Response {
    (
        StatusCode::OK,
        axum::Json(json!({
            env.clone(): {
                cfg.namespace.clone(): [
                    {
                        "name": cfg.app,
                        "nspace": cfg.namespace,
                        "env_name": env,
                        "status": "UP",
                        "version": format!("2.2.11-{}-2", cfg.ticket),
                        "branch": cfg.ticket,
                        "commit_hash": "aaaa1111bbbb2222"
                    }
                ]
            }
        })),
    )
        .into_response()
}

async fn mock_code_pipelines(
    axum::extract::State(cfg): axum::extract::State<MockUpstreamConfig>,
    AxumPath(project): AxumPath<String>,
) -> Response {
    (
        StatusCode::OK,
        axum::Json(json!([
            {
                "id": 7711,
                "ref": cfg.ticket,
                "status": "success",
                "web_url": format!("https://git.example.test/{project}/-/pipelines/7711")
            }
        ])),
    )
        .into_response()
}

async fn mock_code_tags(
    axum::extract::State(cfg): axum::extract::State<MockUpstreamConfig>,
) -> Response {
    (
        StatusCode::OK,
        axum::Json(json!([
            {
                "name": format!("2.2.11-{}-4", cfg.ticket),
                "message": "pipeline 7711",
                "created_at": "2026-11-28T11:30:00Z",
                "commit": {
                    "id": "aaaa4444bbbb5555",
                    "created_at": "2026-11-28T11:30:00Z"
                }
            }
        ])),
    )
        .into_response()
}

async fn start_mock_upstream(cfg: MockUpstreamConfig) -> String {
    let router = Router::new()
        .route("/rest/get_nspace_names", get(mock_env_nspaces))
        .route(
            "/rest/get_all_services_from_env/{env}",
            get(mock_env_services),
        )
        .route(
            "/api/v4/projects/{project}/pipelines",
            get(mock_code_pipelines),
        )
        .route(
            "/api/v4/projects/{project}/repository/tags",
            get(mock_code_tags),
        )
        .with_state(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

async fn submit_and_settle(
    started: &Started,
    context: &ContextId,
    cap: &str,
    key: &str,
    args: Value,
) -> (TerminalKind, Option<String>, Option<Value>) {
    let daemon = &started.daemon;
    let accepted = daemon
        .submit(Intent {
            principal: Principal::Daemon(daemon.info().id),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context: context.clone(),
        })
        .await
        .expect("submit intent");
    for _ in 0..200_000 {
        if let Some(op) = daemon
            .operation(accepted.operation())
            .await
            .expect("operation")
            && let OperationState::Settled(terminal) = &op.record.state
        {
            let kind = terminal.kind();
            let reason = match terminal {
                sw_kernel::Terminal::Failed(e) | sw_kernel::Terminal::Faulted(e) => {
                    Some(e.to_string())
                }
                _ => None,
            };
            let output = op.record.result.map(|r| Value::Object(r.output));
            return (kind, reason, output);
        }
        tokio::task::yield_now().await;
    }
    panic!("operation {cap} (key {key}) never settled");
}

async fn submit_recurring_once(
    started: &Started,
    context: &ContextId,
    cap: &str,
    key: &str,
    args: Value,
) -> Value {
    let daemon = &started.daemon;
    let accepted = daemon
        .submit(Intent {
            principal: Principal::Daemon(daemon.info().id),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context: context.clone(),
        })
        .await
        .expect("submit recurring intent");
    for _ in 0..200_000 {
        if let Some(op) = daemon
            .operation(accepted.operation())
            .await
            .expect("operation")
        {
            if let OperationState::Settled(terminal) = &op.record.state {
                panic!("recurring operation {cap} (key {key}) settled unexpectedly: {terminal:?}");
            }
            if op.record.state.as_str() == "waiting"
                && let Some(res) = op.record.result
            {
                assert_eq!(
                    res.state,
                    TerminalKind::Succeeded,
                    "recurring operation {cap} (key {key}) failed: {:?}",
                    res.error
                );
                return Value::Object(res.output);
            }
        }
        tokio::task::yield_now().await;
    }
    panic!("recurring operation {cap} (key {key}) produced no result");
}

fn write_installed_bundle(
    bundles_dir: &Path,
    bundle_id: &str,
    manifest_text: &str,
    schemas_text: &str,
    exe_bytes: &[u8],
) {
    let manifest_digest =
        sw_digest::digest::<sw_digest::Bundle>(manifest_text).expect("manifest digest");
    let exe_sha = sha256_hex(exe_bytes);
    let gen_digest = installed::generation(&manifest_digest, &exe_sha).expect("generation");
    let hex = installed::digest_dir_name(&gen_digest);

    let gen_dir = bundles_dir.join(bundle_id).join(&hex);
    std::fs::create_dir_all(&gen_dir).expect("mkdir bundle generation");
    std::fs::write(gen_dir.join(installed::MANIFEST), manifest_text).expect("write manifest");
    std::fs::write(gen_dir.join(installed::SCHEMAS), schemas_text).expect("write schemas");
    let exe_path = gen_dir.join(bundle_id);
    std::fs::write(&exe_path, exe_bytes).expect("write executable");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod executable");
    std::fs::write(
        gen_dir.join(installed::INSTALL),
        json!({
            "executable": bundle_id,
            "executable_sha256": exe_sha,
            "trust": "trusted"
        })
        .to_string(),
    )
    .expect("write install.json");
    std::fs::write(bundles_dir.join(bundle_id).join(installed::CURRENT), &hex)
        .expect("write .current");
}

fn open_stock_swd(
    root: &Path,
    bundles_dir: &Path,
    runtime: &Path,
) -> (Started, tokio::net::UnixListener) {
    let state_dir = root.join("state");
    let work_dir = state_dir.join("work");
    let config_dir = root.join("config");
    let sock_dir = root.join("sock");
    for d in [&state_dir, &work_dir, &config_dir, &sock_dir] {
        std::fs::create_dir_all(d).expect("mkdir");
    }

    let daemon_socket = sock_dir.join("sw-api.sock");
    let _ = std::fs::remove_file(&daemon_socket);
    let listener = tokio::net::UnixListener::bind(&daemon_socket).expect("bind dummy sock");
    let confine = Confine {
        state: state_dir.clone(),
        socket: daemon_socket,
        config: config_dir.clone(),
        runtime: Some(runtime.to_owned()),
        sockets: Vec::new(),
    };

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let reading = clock.clone();
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);

    let ext = sw_extensions::register_with_runtime(
        &mut composer,
        Settings {
            installed: bundles_dir.to_path_buf(),
            compiled: Vec::new(),
            work: work_dir,
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: None,
            confine,
            providers: Default::default(),
            ceilings: Default::default(),
            claim_types: None,
        },
        RuntimeConfig::default(),
    )
    .expect("register extensions")
    .expect("bundle registered");

    // Register stock `swd` ticket and universal pipeline families backed ONLY by extension Roles.
    tickets::register_with_roles(
        &mut composer,
        false,
        TicketSettings::default(),
        Some(ext.roles().clone()),
    )
    .expect("register tickets");
    pipelines::register(
        &mut composer,
        &Config::default(),
        ext.roles().clone(),
        false,
        None,
    )
    .expect("register pipelines");

    let composition = composer.compose(1).expect("compose stock swd");
    let store_path = state_dir.join("swd.db");
    let started = driver::open(
        &composition,
        Open {
            path: &store_path,
            policy: allow_all_policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "w4-stock-swd").expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::from_system()),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open stock swd driver");
    (started, listener)
}

fn install_external_pack(
    pack_repo: &Path,
    cmd_pkg: &str,
    bin_stage: &Path,
    bundles_dir: &Path,
    mock_url: &str,
) -> (String, Value) {
    let bin_path = bin_stage.join("external-org-pack-bin");
    let build = Command::new("go")
        .current_dir(pack_repo)
        .env("GOTOOLCHAIN", "local")
        .args(["build", "-o"])
        .arg(&bin_path)
        .arg(cmd_pkg)
        .output()
        .expect("run go build on external pack");
    assert!(
        build.status.success(),
        "go build {cmd_pkg} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let manifest_out = Command::new(&bin_path)
        .arg("-print-manifest")
        .output()
        .expect("external pack -print-manifest");
    assert!(
        manifest_out.status.success(),
        "external pack -print-manifest failed: {}",
        String::from_utf8_lossy(&manifest_out.stderr)
    );
    let manifest_text = String::from_utf8(manifest_out.stdout).expect("manifest utf8");
    let schemas_out = Command::new(&bin_path)
        .arg("-print-schemas")
        .output()
        .expect("external pack -print-schemas");
    assert!(
        schemas_out.status.success(),
        "external pack -print-schemas failed: {}",
        String::from_utf8_lossy(&schemas_out.stderr)
    );
    let schemas_text = String::from_utf8(schemas_out.stdout).expect("schemas utf8");

    let manifest_val: Value = serde_json::from_str(&manifest_text).expect("parse manifest");
    let bundle_id = manifest_val["bundle"]
        .as_str()
        .expect("manifest.bundle")
        .to_owned();

    // Wrap the compiled Go binary so the bundle process receives the local mock upstream URLs
    // even under `sw-extensions`' cleared subprocess environment.
    let mut env_lines = format!(
        "export SOMEWHERE_MOCK_UPSTREAM_URL={mock_url}\nexport GITLAB_URL={mock_url}\nexport GITLAB_ACCESS_TOKEN=test-token\nexport SOMEWHERE_ISSUES_BASE_URL=https://issues.example.test/issue/\n"
    );
    if let Ok(extra_vars) = std::env::var("SOMEWHERE_EXTERNAL_PACK_UPSTREAM_ENVS") {
        for var in extra_vars
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            env_lines.push_str(&format!("export {var}={mock_url}\n"));
        }
    }
    let wrapper = format!("#!/bin/sh\n{env_lines}exec {} \"$@\"\n", bin_path.display());
    write_installed_bundle(
        bundles_dir,
        &bundle_id,
        &manifest_text,
        &schemas_text,
        wrapper.as_bytes(),
    );
    (bundle_id, manifest_val)
}

fn install_synthetic_org_pack(bundles_dir: &Path) -> String {
    let any_obj_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": true
    });
    let err_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": ["code", "reason", "message"],
        "properties": {
            "code": {"type": "string"},
            "reason": {"type": "string"},
            "message": {"type": "string"}
        }
    });
    let any_dig = sw_digest::digest::<sw_digest::Schema>(&any_obj_schema.to_string())
        .expect("any schema digest")
        .to_string();
    let err_dig = sw_digest::digest::<sw_digest::Schema>(&err_schema.to_string())
        .expect("err schema digest")
        .to_string();

    let config_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "properties": {}
    });
    let config_digest = sw_digest::digest::<sw_digest::Schema>(&config_schema.to_string())
        .expect("config schema digest")
        .to_string();

    let schemas = json!({
        &any_dig: any_obj_schema,
        &err_dig: err_schema,
        &config_digest: config_schema,
    });
    let schemas_text = serde_json::to_string_pretty(&schemas).expect("schemas json");

    let observe_cap = json!({
        "capability": "acme.envs.observe.v1",
        "summary": "Observe synthetic org environments into the acme-envs View.",
        "effect": "repeatable_read",
        "concurrency": "none",
        "leases": [],
        "when_busy": "reject",
        "cancellation": ["before_effect", "during_effect"],
        "steerable": [],
        "callers": ["tool"],
        "schema_in": any_dig,
        "schema_out": any_dig,
        "error_schema": err_dig,
        "max_result_bytes": 65536,
        "timeout_seconds": 30,
        "selection": {"use_when": "Observe synthetic org environments."},
        "prerequisites": [],
        "examples": [{"arguments": {}}],
        "presentation": {"form": "schema", "renderer": null},
        "publishes": ["acme-envs"]
    });
    let plan_cap = json!({
        "capability": "acme.release.plan.v1",
        "summary": "Read acme-envs and core pipelines via host.view and build a release plan.",
        "effect": "repeatable_read",
        "concurrency": "none",
        "leases": [],
        "when_busy": "reject",
        "cancellation": ["before_effect", "during_effect"],
        "steerable": [],
        "callers": ["tool"],
        "schema_in": any_dig,
        "schema_out": any_dig,
        "error_schema": err_dig,
        "max_result_bytes": 65536,
        "timeout_seconds": 30,
        "selection": {"use_when": "Plan a synthetic org release."},
        "prerequisites": [],
        "examples": [{"arguments": {"namespace": "ns-20", "service": "api", "branch": "DEV-42"}}],
        "presentation": {"form": "schema", "renderer": null}
    });

    let manifest = json!({
        "bundle": SYNTHETIC_BUNDLE,
        "publisher": "acme",
        "version": "0.1.0",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "configuration": config_digest,
        "config_schema": config_schema,
        "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
        "limits": {
            "cpu_percent": 100,
            "memory_mib": 256,
            "tasks": 32,
            "in_flight": 4
        },
        "devices": [],
        "network": [],
        "optional": [],
        "permissions": [],
        "requires": [],
        "secrets": [],
        "required_host_features": ["fold_views", "multi_role", "host_callbacks"],
        "host_permissions": {
            "capabilities": [],
            "views": ["acme-envs", "pipelines"]
        },
        "ticket_role": {
            "class": "evidence_only",
            "kind": "acme-issues",
            "verbs": ["read", "resolve"]
        },
        "code_role": {
            "class": "evidence_only",
            "kind": "acme-git",
            "verbs": ["resolve", "pipelines"]
        },
        "provides": [observe_cap, plan_cap],
        "views": [
            {
                "view": "acme-envs",
                "capability": "acme.envs.observe.v1",
                "rows": "/environments",
                "key": "/key",
                "replace": true,
                "stale_seconds": 150,
                "unavailable_seconds": 360
            }
        ]
    });
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("manifest json");
    let manifest_digest =
        sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("manifest digest");

    // Self-contained Python 3 Bundle Protocol 2 subprocess speaking JSON-RPC 2.0 over stdio.
    let script = format!(
        r#"#!/usr/bin/env python3
import json
import sys

BUNDLE_DIGEST = "{manifest_digest}"
NEXT_ID = 1

def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()

def call_host_view(call_token, view_name):
    global NEXT_ID
    req_id = NEXT_ID
    NEXT_ID += 1
    send({{
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "host.view",
        "params": {{
            "call_token": call_token,
            "view": view_name
        }}
    }})
    while True:
        line = sys.stdin.readline()
        if not line:
            raise RuntimeError("EOF waiting for host.view response")
        msg = json.loads(line)
        if msg.get("id") == req_id and ("result" in msg or "error" in msg):
            if "error" in msg and msg["error"] is not None:
                raise RuntimeError("host.view error: " + json.dumps(msg["error"]))
            return msg["result"]

def handle(msg):
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {{}}

    if req_id is None:
        return

    if method == "hello":
        send({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "protocol": 2,
                "bundle": BUNDLE_DIGEST,
                "capabilities": ["acme.envs.observe.v1", "acme.release.plan.v1"],
                "ticket_role": {{"kind": "acme-issues", "verbs": ["read", "resolve"]}},
                "code_role": {{"kind": "acme-git", "verbs": ["resolve", "pipelines"]}}
            }}
        }})
        return

    if method == "probe":
        send({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{"ready": True, "bundle": "{SYNTHETIC_BUNDLE}", "version": "0.1.0"}}
        }})
        return

    if method in ("ticket.resolve", "tickets.resolve"):
        raw = str(params.get("key_or_url") or params.get("key") or "").strip().upper()
        send({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "ticket": {{
                    "source": "acme-issues",
                    "id": raw,
                    "canonical_key": "acme-issues:" + raw,
                    "web_url": "https://issues.example.test/item/" + raw
                }}
            }}
        }})
        return

    if method == "code.pipelines":
        repo = str(params.get("repository", ""))
        ref = str(params.get("reference", ""))
        send({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "pipelines": [
                    {{
                        "id": "8801",
                        "repository": repo,
                        "reference": ref,
                        "state": "success",
                        "web_url": f"https://git.example.test/{{repo}}/-/pipelines/8801",
                        "jobs": ["build", "test"],
                        "published_versions": ["1.4.0-" + ref]
                    }}
                ]
            }}
        }})
        return

    if method == "invoke":
        cap = params.get("capability", "")
        args = params.get("arguments") or {{}}
        token = params.get("call_token", "")
        if cap == "acme.envs.observe.v1":
            send({{
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {{
                    "summary": "Observed 1 synthetic org environment.",
                    "data": {{
                        "environments": [
                            {{
                                "key": "staging",
                                "environment": "staging",
                                "namespaces": ["ns-20"]
                            }}
                        ]
                    }}
                }}
            }})
            return
        if cap == "acme.release.plan.v1":
            envs_view = call_host_view(token, "acme-envs")
            pipes_view = call_host_view(token, "pipelines")
            env_name = "unknown"
            target_ns = str(args.get("namespace", ""))
            for row in envs_view.get("rows", []):
                cur = row.get("current") or {{}}
                if target_ns in cur.get("namespaces", []):
                    env_name = cur.get("environment", "unknown")
            pipe_id = None
            pipe_status = None
            for row in pipes_view.get("rows", []):
                cur = row.get("current") or {{}}
                pipe_id = cur.get("pipeline")
                pipe_status = cur.get("status")
            send({{
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {{
                    "summary": f"Planned release to {{env_name}}/{{target_ns}}.",
                    "data": {{
                        "plan": {{
                            "environment": env_name,
                            "namespace": target_ns,
                            "service": args.get("service", ""),
                            "branch": args.get("branch", ""),
                            "pipeline": pipe_id,
                            "pipeline_status": pipe_status,
                            "state": "deployable"
                        }}
                    }}
                }}
            }})
            return

    send({{
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {{"code": -32601, "message": "method not found: " + method}}
    }})

for raw_line in sys.stdin:
    raw_line = raw_line.strip()
    if not raw_line:
        continue
    handle(json.loads(raw_line))
"#
    );

    write_installed_bundle(
        bundles_dir,
        SYNTHETIC_BUNDLE,
        &manifest_text,
        &schemas_text,
        script.as_bytes(),
    );
    SYNTHETIC_BUNDLE.to_owned()
}

// Direct Cargo runs use the same scope probe as the repository runner. Keep the
// discovered path local to this proof, including when libtest shares the process.
fn verified_runtime_dir() -> Option<PathBuf> {
    let probe = Command::new("bash")
        .args([
            "-c",
            include_str!("../../../tools/scripts/w4-systemd-runtime.sh"),
        ])
        .output()
        .expect("run Wave 4 systemd user scope probe");
    let diagnostic = String::from_utf8_lossy(&probe.stderr);
    assert!(probe.status.success(), "{diagnostic}");
    if probe.stdout.is_empty() {
        eprint!("{diagnostic}");
        return None;
    }
    let path = probe.stdout.strip_suffix(b"\n").expect("runtime path line");
    Some(PathBuf::from(OsStr::from_bytes(path)))
}

async fn run_synthetic_org_pack_proof(runtime: &Path) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let bundles_dir = root.join("bundles");
    std::fs::create_dir_all(&bundles_dir).expect("mkdir bundles");

    let bundle_id = install_synthetic_org_pack(&bundles_dir);
    let (loaded, rejected) = installed::load(&bundles_dir);
    assert!(
        rejected.is_empty(),
        "synthetic bundle {bundle_id} rejected: {rejected:?}"
    );
    assert_eq!(loaded.len(), 1, "expected 1 installed synthetic bundle");

    let (started, _listener) = open_stock_swd(root, &bundles_dir, runtime);
    let ctx: ContextId = bundle_id.parse().expect("bundle context");

    // Before starting the synthetic pack, universal `pipelines.observe.v1` returns empty cleanly.
    let pre_out = submit_recurring_once(
        &started,
        &ctx,
        pipelines::OBSERVE_CAPABILITY,
        "synthetic-pipelines-before-pack",
        json!({
            "refs": [{"repository": "acme/api", "reference": "DEV-42"}]
        }),
    )
    .await;
    assert_eq!(
        pre_out["pipelines"].as_array().map(Vec::len),
        Some(0),
        "expected empty pipelines before CodeRole extension starts"
    );

    // Start the synthetic subprocess bundle in its matching context.
    let (start_kind, start_err, _) = submit_and_settle(
        &started,
        &ctx,
        "kernel.module.start.v1",
        "start-synthetic-pack",
        json!({"bundle": bundle_id}),
    )
    .await;
    assert_eq!(
        start_kind,
        TerminalKind::Succeeded,
        "kernel.module.start.v1 for {bundle_id} failed: {start_err:?}"
    );

    // 1. Declarative FoldSpec View (`acme-envs`) populated by pack capability.
    let (obs_kind, obs_err, _) = submit_and_settle(
        &started,
        &ctx,
        "acme.envs.observe.v1",
        "observe-acme-envs",
        json!({}),
    )
    .await;
    assert_eq!(
        obs_kind,
        TerminalKind::Succeeded,
        "acme.envs.observe.v1 failed: {obs_err:?}"
    );

    let envs_page = started
        .daemon
        .view(ViewRequest {
            view: "acme-envs".into(),
            context: ctx.clone(),
            ..ViewRequest::default()
        })
        .await
        .expect("read acme-envs view");
    assert_eq!(envs_page.rows.len(), 1);
    assert_eq!(
        envs_page.rows[0]["current"]["environment"],
        json!("staging")
    );
    assert_eq!(envs_page.rows[0]["current"]["namespaces"], json!(["ns-20"]));

    // 2. `tickets.resolve.v1` served via the synthetic pack's `TicketRole`.
    let (tick_kind, tick_err, tick_out) = submit_and_settle(
        &started,
        &ctx,
        tickets::RESOLVE_CAPABILITY,
        "resolve-dev-42",
        json!({"input": "DEV-42", "fetch": false}),
    )
    .await;
    assert_eq!(
        tick_kind,
        TerminalKind::Succeeded,
        "tickets.resolve.v1 via synthetic TicketRole failed: {tick_err:?}"
    );
    let tick_out = tick_out.expect("ticket output");
    assert_eq!(tick_out["reference"]["source"], json!("acme-issues"));
    assert_eq!(tick_out["reference"]["id"], json!("DEV-42"));
    assert_eq!(
        tick_out["url"],
        json!("https://issues.example.test/item/DEV-42")
    );

    // 3. Universal `pipelines.observe.v1` + `"pipelines"` View backed by `CodeRole`.
    let pipe_out = submit_recurring_once(
        &started,
        &ctx,
        pipelines::OBSERVE_CAPABILITY,
        "observe-synthetic-pipelines",
        json!({
            "refs": [{"repository": "acme/api", "reference": "DEV-42"}]
        }),
    )
    .await;
    let pipe_rows = pipe_out["pipelines"]
        .as_array()
        .unwrap_or_else(|| panic!("expected pipelines array in {pipe_out}"));
    assert_eq!(pipe_rows.len(), 1);
    assert_eq!(pipe_rows[0]["provider"], json!("acme-git"));
    assert_eq!(pipe_rows[0]["project"], json!("acme/api"));
    assert_eq!(pipe_rows[0]["pipeline"], json!(8801));
    assert_eq!(pipe_rows[0]["ref"], json!("DEV-42"));
    assert_eq!(pipe_rows[0]["status"], json!("success"));

    let pipelines_view = started
        .daemon
        .view(ViewRequest {
            view: pipelines::VIEW.into(),
            context: ctx.clone(),
            ..ViewRequest::default()
        })
        .await
        .expect("read pipelines view");
    assert_eq!(pipelines_view.rows.len(), 1);
    assert_eq!(pipelines_view.rows[0]["current"]["pipeline"], json!(8801));

    // 4. `acme.release.plan.v1` reads `acme-envs` and core's `"pipelines"` View via `host.view`.
    let (plan_kind, plan_err, plan_out) = submit_and_settle(
        &started,
        &ctx,
        "acme.release.plan.v1",
        "plan-ns-20",
        json!({"namespace": "ns-20", "service": "api", "branch": "DEV-42"}),
    )
    .await;
    assert_eq!(
        plan_kind,
        TerminalKind::Succeeded,
        "acme.release.plan.v1 via host.view failed: {plan_err:?}"
    );
    let plan_out = plan_out.expect("plan output");
    assert_eq!(plan_out["plan"]["environment"], json!("staging"));
    assert_eq!(plan_out["plan"]["namespace"], json!("ns-20"));
    assert_eq!(plan_out["plan"]["pipeline"], json!(8801));
    assert_eq!(plan_out["plan"]["pipeline_status"], json!("success"));
    assert_eq!(plan_out["plan"]["state"], json!("deployable"));

    // Clean shutdown.
    let (stop_kind, stop_err, _) = submit_and_settle(
        &started,
        &ctx,
        "kernel.module.stop.v1",
        "stop-synthetic-pack",
        json!({"bundle": bundle_id}),
    )
    .await;
    assert_eq!(
        stop_kind,
        TerminalKind::Succeeded,
        "kernel.module.stop.v1 for {bundle_id} failed: {stop_err:?}"
    );
    started.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stock_swd_loads_external_org_pack_for_views_tickets_and_pipelines() {
    let Some(runtime) = verified_runtime_dir() else {
        return;
    };
    let Some(pack_dir_raw) = std::env::var_os(EXTERNAL_PACK_DIR_ENV) else {
        run_synthetic_org_pack_proof(&runtime).await;
        return;
    };

    // When SOMEWHERE_EXTERNAL_PACK_DIR is explicitly set, NEVER return early silently.
    let pack_repo = PathBuf::from(&pack_dir_raw);
    assert!(
        pack_repo.is_dir(),
        "{EXTERNAL_PACK_DIR_ENV} does not name an existing directory: {}",
        pack_repo.display()
    );
    let cmd_pkg = discover_pack_cmd(&pack_repo).unwrap_or_else(|| {
        panic!(
            "{EXTERNAL_PACK_DIR_ENV} has no ./cmd/*/main.go under {}",
            pack_repo.display()
        )
    });
    let env_or = |key: &str, default: &str| {
        std::env::var(key)
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default.to_owned())
    };
    let target_repo = env_or("SOMEWHERE_EXTERNAL_PACK_REPO", "acme/api");
    let target_ticket = env_or("SOMEWHERE_EXTERNAL_PACK_TICKET", "DEV-42");
    let target_app = env_or("SOMEWHERE_EXTERNAL_PACK_APP", "api");
    let target_ns = env_or("SOMEWHERE_EXTERNAL_PACK_NAMESPACE", "ns-20");
    let target_env = env_or("SOMEWHERE_EXTERNAL_PACK_ENV", "staging");

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let bin_stage = root.join("bin");
    let bundles_dir = root.join("bundles");
    std::fs::create_dir_all(&bin_stage).expect("mkdir bin");
    std::fs::create_dir_all(&bundles_dir).expect("mkdir bundles");

    let mock_url = start_mock_upstream(MockUpstreamConfig {
        env_name: target_env.clone(),
        namespace: target_ns.clone(),
        app: target_app.clone(),
        ticket: target_ticket.clone(),
    })
    .await;
    let (bundle_id, manifest_val) =
        install_external_pack(&pack_repo, &cmd_pkg, &bin_stage, &bundles_dir, &mock_url);
    assert!(!bundle_id.is_empty(), "bundle id must be non-empty");
    let (loaded, rejected) = installed::load(&bundles_dir);
    assert!(
        rejected.is_empty(),
        "external bundle {bundle_id} rejected: {rejected:?}"
    );
    assert_eq!(loaded.len(), 1, "expected 1 installed bundle");

    let first_view = manifest_val["views"]
        .as_array()
        .and_then(|v| v.first())
        .expect("manifest must declare at least one view");
    let primary_view = first_view["view"]
        .as_str()
        .expect("manifest.views[0].view")
        .to_owned();
    let primary_observe_cap = first_view["capability"]
        .as_str()
        .expect("manifest.views[0].capability")
        .to_owned();
    let ticket_kind = manifest_val["ticket_role"]["kind"]
        .as_str()
        .expect("manifest.ticket_role.kind")
        .to_owned();
    let code_kind = manifest_val["code_role"]["kind"]
        .as_str()
        .expect("manifest.code_role.kind")
        .to_owned();
    let provides = manifest_val["provides"]
        .as_array()
        .expect("manifest.provides");
    let plan_cap = provides
        .iter()
        .filter_map(|p| p["capability"].as_str())
        .find(|c| c.ends_with(".plan.v1"))
        .map(str::to_owned);
    let versions_cap = provides
        .iter()
        .filter_map(|p| p["capability"].as_str())
        .find(|c| c.contains("versions.observe.v1"))
        .map(str::to_owned);

    let (started, _listener) = open_stock_swd(root, &bundles_dir, &runtime);
    let ctx: ContextId = bundle_id.parse().expect("bundle context");

    // Before starting the external pack, universal `pipelines.observe.v1` returns empty cleanly.
    let pre_out = submit_recurring_once(
        &started,
        &ctx,
        pipelines::OBSERVE_CAPABILITY,
        "pipelines-before-pack",
        json!({
            "refs": [{"repository": target_repo, "reference": target_ticket}]
        }),
    )
    .await;
    assert_eq!(
        pre_out["pipelines"].as_array().map(Vec::len),
        Some(0),
        "expected empty pipelines before any CodeRole extension is started"
    );

    // Start the out-of-tree subprocess bundle in its matching context.
    let (start_kind, start_err, _) = submit_and_settle(
        &started,
        &ctx,
        "kernel.module.start.v1",
        "start-org-pack",
        json!({"bundle": bundle_id}),
    )
    .await;
    assert_eq!(
        start_kind,
        TerminalKind::Succeeded,
        "kernel.module.start.v1 for {bundle_id} failed: {start_err:?}"
    );

    // 1. Primary declarative FoldSpec View populated by the pack's observation capability.
    let (obs_kind, obs_err, _) = submit_and_settle(
        &started,
        &ctx,
        &primary_observe_cap,
        "observe-primary-view",
        json!({}),
    )
    .await;
    assert_eq!(
        obs_kind,
        TerminalKind::Succeeded,
        "{primary_observe_cap} failed: {obs_err:?}"
    );

    let ns_page = started
        .daemon
        .view(ViewRequest {
            view: primary_view.clone(),
            context: ctx.clone(),
            ..ViewRequest::default()
        })
        .await
        .expect("read primary declarative view");
    assert!(
        !ns_page.rows.is_empty(),
        "expected rows in declarative {primary_view} View, got {:?}",
        ns_page.rows
    );

    if let Some(ref ver_cap) = versions_cap {
        let account = env_or(
            "SOMEWHERE_EXTERNAL_PACK_ACCOUNT",
            &format!("{code_kind}/127.0.0.1"),
        );
        let (ver_kind, ver_err, _) = submit_and_settle(
            &started,
            &ctx,
            ver_cap,
            "observe-versions",
            json!({"account": account}),
        )
        .await;
        assert_eq!(
            ver_kind,
            TerminalKind::Succeeded,
            "{ver_cap} failed: {ver_err:?}"
        );
    }

    // 2. `tickets.resolve.v1` served via the pack's `TicketRole`.
    let (tick_kind, tick_err, tick_out) = submit_and_settle(
        &started,
        &ctx,
        tickets::RESOLVE_CAPABILITY,
        "resolve-pack-ticket",
        json!({"input": target_ticket, "fetch": false}),
    )
    .await;
    assert_eq!(
        tick_kind,
        TerminalKind::Succeeded,
        "tickets.resolve.v1 via TicketRole failed: {tick_err:?}"
    );
    let tick_out = tick_out.expect("ticket output");
    assert_eq!(tick_out["reference"]["source"], json!(ticket_kind));
    assert_eq!(tick_out["reference"]["id"], json!(target_ticket));

    // 3. Universal `pipelines.observe.v1` + `"pipelines"` View backed by the pack's `CodeRole`.
    let pipe_out = submit_recurring_once(
        &started,
        &ctx,
        pipelines::OBSERVE_CAPABILITY,
        "observe-pipelines-via-role",
        json!({
            "refs": [{"repository": target_repo, "reference": target_ticket}]
        }),
    )
    .await;
    let pipe_rows = pipe_out["pipelines"]
        .as_array()
        .unwrap_or_else(|| panic!("expected pipelines array in {pipe_out}"));
    assert_eq!(pipe_rows.len(), 1);
    assert_eq!(pipe_rows[0]["provider"], json!(code_kind));
    assert_eq!(pipe_rows[0]["project"], json!(target_repo));
    assert_eq!(pipe_rows[0]["pipeline"], json!(7711));
    assert_eq!(pipe_rows[0]["ref"], json!(target_ticket));
    assert_eq!(pipe_rows[0]["status"], json!("success"));

    let pipelines_view = started
        .daemon
        .view(ViewRequest {
            view: pipelines::VIEW.into(),
            context: ctx.clone(),
            ..ViewRequest::default()
        })
        .await
        .expect("read pipelines view");
    assert_eq!(pipelines_view.rows.len(), 1);
    assert_eq!(pipelines_view.rows[0]["current"]["pipeline"], json!(7711));
    assert_eq!(
        pipelines_view.rows[0]["current"]["status"],
        json!("success")
    );

    // 4. Pack planning capability reads declarative Views + core's `"pipelines"` View via `host.view`.
    if let Some(ref cap) = plan_cap {
        let (plan_kind, plan_err, plan_out) = submit_and_settle(
            &started,
            &ctx,
            cap,
            "plan-pack-release",
            json!({
                "namespace": target_ns,
                "apps": [target_app],
                "branch": target_ticket
            }),
        )
        .await;
        assert_eq!(
            plan_kind,
            TerminalKind::Succeeded,
            "{cap} via external org pack failed: {plan_err:?}"
        );
        let plan_out = plan_out.expect("plan output");
        assert_eq!(plan_out["plan"]["environment"], json!(target_env));
        assert_eq!(plan_out["plan"]["namespace"], json!(target_ns));
    }

    // Clean shutdown of external pack process and driver.
    let (stop_kind, stop_err, _) = submit_and_settle(
        &started,
        &ctx,
        "kernel.module.stop.v1",
        "stop-org-pack",
        json!({"bundle": bundle_id}),
    )
    .await;
    assert_eq!(
        stop_kind,
        TerminalKind::Succeeded,
        "kernel.module.stop.v1 for {bundle_id} failed: {stop_err:?}"
    );
    started.daemon.stop();
}
