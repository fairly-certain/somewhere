//! Wave-3 Slice W3-A integration tests:
//! 1) 2-level content-addressed bundle store (`<bundles>/<id>/<sha256>/`) with two coexisting
//!    digests of the same bundle ID, flat backward compatibility, and upgrade preserving sibling
//!    digests;
//! 2) Two-Context (`personal` vs. `acme`) live process and broker-principal isolation
//!    (`bundle:<id>@<exec_digest>#ctx:<ctx>`) for identical bundle bytes, plus shared
//!    `(digest, None, None)` for stateless bundles;
//! 3) Manifest fidelity: `leases` (with `context_scoped`), `compensates`, `callers` (`Model` vs
//!    `Tool`-only), `CliHint`, `NonReplayable`, `ReconcilableWrite` over JSON-RPC `"reconcile"`
//!    (including crash/missing-process fallback to `Disposition::Unknown`), multi-role org pack
//!    (`ticket_role` + `code_role` + `registry_role` + `network_role` + `provides`), and
//!    declarative kernel-evaluated `FoldSpec` Views + `NotificationRule`s.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use sw_bundle::frame::{self, Conn};
use sw_compute::{Clock, SystemClock};
use sw_core::{Composer, DriverConfig, Open, Started, driver};
use sw_extensions::confine::{CONFINEMENT_UNSUPPORTED_HOST, Confine, Mechanism, Tier};
use sw_extensions::installed::{self, Trust};
use sw_extensions::manifest::Manifest;
use sw_extensions::upgrade::{
    BundleFetcher, FetchError, FetchRequest, FetchedBundle, UpgradeSettings,
};
use sw_extensions::{Brokering, ProcessKey, Settings, broker_principal};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Attempt, CapabilityName, ContextId, DaemonIdentity, Disposition, Effect, EffectCall,
    EffectClass, EffectFuture, Execute, Fence, Intent, IntentKey, KernelConfig, LeaseOn,
    LeaseScope, OperationId, Principal, Receipt, ResourceKind, RestartCount, RngIds, SchemaDoc,
    Submitted, ViewRequest,
};
use tokio::io::BufReader;

const PACK_ID: &str = "org-pack";

pub(crate) fn run_pack_subprocess_from_args(args: &[String]) -> i32 {
    let digest = args.get(2).cloned().unwrap_or_default();
    let mode = args.get(3).cloned().unwrap_or_else(|| "normal".into());
    run_pack_subprocess(&digest, &mode)
}

pub(crate) async fn run_all() {
    test_two_level_content_addressed_store_coexistence().await;
    eprintln!("test two_level_content_addressed_store_coexistence ... ok");
    test_two_context_process_and_broker_principal_isolation().await;
    eprintln!("test two_context_process_and_broker_principal_isolation ... ok");
    test_manifest_fidelity_multi_role_and_fold_views().await;
    eprintln!("test manifest_fidelity_multi_role_and_fold_views ... ok");
    test_reconcilable_write_rpc_and_crash_unknown_fallback().await;
    eprintln!("test reconcilable_write_rpc_and_crash_unknown_fallback ... ok");
    test_confinement_matrix_reason_codes();
    eprintln!("test confinement_matrix_reason_codes ... ok");
}

// --- Subprocess pack -------------------------------------------------------------------

fn run_pack_subprocess(digest: &str, mode: &str) -> i32 {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    let mode = mode.to_owned();
    let digest = digest.to_owned();
    rt.block_on(async move {
        let (conn, mut inbox) = Conn::open(BufReader::new(tokio::io::stdin()), tokio::io::stdout());
        let mut broker_path = String::new();
        let pid = std::process::id();
        let mut invoked = 0u64;
        while let Some(req) = inbox.requests.recv().await {
            match req.method.as_str() {
                frame::HELLO => {
                    broker_path = req.params["broker"].as_str().unwrap_or_default().to_owned();
                    let caps = if mode == "broker-only" {
                        json!(["orgpack.whoami.v1"])
                    } else {
                        json!([
                            "orgpack.deploy.v1",
                            "orgpack.items.read.v1",
                            "orgpack.provision.v1",
                            "orgpack.rollback.v1"
                        ])
                    };
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "protocol": 2,
                            "bundle": digest,
                            "capabilities": caps,
                        })),
                    );
                }
                frame::PROBE => {
                    let _ = conn.answer(req.id, Ok(json!({"ready": true})));
                }
                frame::INVOKE => {
                    invoked += 1;
                    let cap = req.params["capability"].as_str().unwrap_or_default();
                    let ctx = req.params["context"].as_str().unwrap_or("default");
                    let answer = match cap {
                        "orgpack.whoami.v1" => json!({
                            "data": {
                                "pid": pid,
                                "broker": broker_path,
                                "context": ctx,
                                "invoked": invoked,
                            },
                            "summary": format!("pid={pid} ctx={ctx}")
                        }),
                        "orgpack.items.read.v1" => json!({
                            "data": {
                                "items": [
                                    {"key": "qa-1", "status": "ready", "version": "1.0.0"},
                                    {"key": "qa-2", "status": "deploying", "version": "1.1.0"}
                                ],
                                "complete": true,
                                "detail": "all namespaces checked"
                            },
                            "summary": "observed 2 items"
                        }),
                        _ => json!({
                            "data": {"ok": true, "invoked": invoked},
                            "summary": "ok"
                        }),
                    };
                    let _ = conn.answer(req.id, Ok(answer));
                }
                "reconcile" => {
                    let action = req.params["arguments"]["reconcile_case"]
                        .as_str()
                        .unwrap_or("unknown");
                    if action == "crash" {
                        std::process::exit(9);
                    }
                    let reply = match action {
                        "completed" => json!({
                            "disposition": "completed",
                            "data": {"ok": true, "invoked": 0},
                            "summary": "reconciled completed",
                            "resource_generation": 7,
                            "native": {"source": "remote-log"}
                        }),
                        "pending" => json!({
                            "disposition": "pending",
                            "retry_seconds": 3,
                            "native": {"in_progress": true}
                        }),
                        "absent" => json!({
                            "disposition": "absent",
                            "proof": "rev-42",
                            "basis": "attempt_record",
                            "native": {"checked": true}
                        }),
                        "absent_unproven" => json!({
                            "disposition": "absent",
                            "proof": "   ",
                            "native": {"checked": false}
                        }),
                        _ => json!({
                            "disposition": "unknown",
                            "native": {"reason": "indeterminate"}
                        }),
                    };
                    let _ = conn.answer(req.id, Ok(reply));
                }
                _ => {}
            }
        }
    });
    0
}

// --- Helpers ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn schema_doc(val: Value) -> (String, Value) {
    let dig = sw_digest::digest::<sw_digest::Schema>(&val.to_string())
        .expect("schema digest")
        .to_string();
    (dig, val)
}

fn script_bytes(digest: &str, mode: &str) -> Vec<u8> {
    let me = std::env::current_exe().expect("current_exe");
    format!(
        "#!/bin/sh\nexec '{}' --pack-subprocess '{digest}' '{mode}'\n",
        me.display()
    )
    .into_bytes()
}

fn policy() -> Policy {
    let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {principal: '*', action: '*'}, effect: allow}\n";
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse("policy.yaml", user_yaml).expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            ["*"]
                .into_iter()
                .map(|action| SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: action.into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                })
                .collect(),
        )
        .expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

fn kill_group(group: u32) {
    if group <= 1 {
        return;
    }
    let _ = std::process::Command::new("kill")
        .args(["-KILL", "--", &format!("-{group}")])
        .status();
}

async fn settled(daemon: &sw_core::Daemon, operation: OperationId) -> Value {
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        let read = daemon
            .operation(operation)
            .await
            .expect("op")
            .expect("exists");
        if read.record.settled() {
            let error = read
                .record
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .map(|e| json!({"reason": e.reason, "message": e.message}));
            let output = read.record.result.as_ref().map(|r| r.output.clone());
            return json!({
                "state": read.record.state.as_str(),
                "error": error,
                "output": output
            });
        }
        changes.changed().await.expect("changed");
    }
}

async fn submit(
    daemon: &sw_core::Daemon,
    principal: Principal,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> Value {
    let sub = daemon
        .submit(Intent {
            principal,
            delegation: None,
            parent: None,
            key: IntentKey::new(key.to_owned()).expect("key"),
            capability: CapabilityName::new(capability).expect("cap"),
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context,
        })
        .await
        .expect("submit");
    let op = match sub {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("unexpected submit: {other:?}"),
    };
    settled(daemon, op).await
}

fn build_broker_pack_manifest(version: &str) -> (String, String, String) {
    let (cfg_dig, cfg_val) = schema_doc(json!({"type": "object"}));
    let (in_dig, in_val) = schema_doc(json!({"type": "object", "properties": {}}));
    let (out_dig, out_val) = schema_doc(json!({
        "type": "object",
        "properties": {
            "pid": {"type": "integer"},
            "broker": {"type": "string"},
            "context": {"type": "string"},
            "invoked": {"type": "integer"}
        }
    }));
    let (err_dig, err_val) = schema_doc(json!({"type": "object"}));
    let mut schemas = BTreeMap::new();
    schemas.insert(cfg_dig.clone(), cfg_val);
    schemas.insert(in_dig.clone(), in_val);
    schemas.insert(out_dig.clone(), out_val);
    schemas.insert(err_dig.clone(), err_val);

    let manifest = json!({
        "bundle": PACK_ID,
        "version": version,
        "publisher": "fairlycertain",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["any"],
        "configuration": cfg_dig,
        "destinations": [{
            "name": "api",
            "base": "https://api.example.test",
            "account": "API_TOKEN",
            "credential": "bearer"
        }],
        "provides": [{
            "capability": "orgpack.whoami.v1",
            "summary": "Report process pid, broker socket, and context.",
            "effect": "repeatable_read",
            "concurrency": "none",
            "leases": [],
            "when_busy": "reject",
            "cancellation": ["before_effect"],
            "callers": ["model", "tool"],
            "schema_in": in_dig,
            "schema_out": out_dig,
            "error_schema": err_dig,
            "max_result_bytes": 4096,
            "timeout_seconds": 15,
            "selection": {"use_when": "Inspecting context isolation."},
            "prerequisites": [],
            "examples": [],
            "presentation": {"form": "schema", "renderer": null}
        }],
        "requires": [],
        "optional": [],
        "secrets": [],
        "network": [],
        "devices": [],
        "permissions": [],
        "required_host_features": ["broker_destinations"]
    });
    let m_str = serde_json::to_string_pretty(&manifest).expect("json");
    let digest = sw_digest::digest::<sw_digest::Bundle>(&m_str)
        .expect("digest")
        .to_string();
    let s_str = serde_json::to_string_pretty(&schemas).expect("schemas");
    (m_str, s_str, digest)
}

fn build_rich_org_pack_manifest(version: &str) -> (String, String, String) {
    let (cfg_dig, cfg_val) = schema_doc(json!({"type": "object"}));
    let (read_in_dig, read_in_val) = schema_doc(json!({"type": "object", "properties": {}}));
    let (read_out_dig, read_out_val) = schema_doc(json!({
        "type": "object",
        "properties": {
            "items": {"type": "array"},
            "complete": {"type": "boolean"},
            "detail": {"type": "string"}
        }
    }));
    let (ns_in_dig, ns_in_val) = schema_doc(json!({
        "type": "object",
        "required": ["namespace"],
        "properties": {
            "namespace": {"type": "string", "description": "Target QA namespace."}
        }
    }));
    let (prov_in_dig, prov_in_val) = schema_doc(json!({
        "type": "object",
        "properties": {
            "workspace": {"type": "string"},
            "reconcile_case": {"type": "string"}
        }
    }));
    let (ok_out_dig, ok_out_val) = schema_doc(json!({
        "type": "object",
        "properties": {
            "ok": {"type": "boolean"},
            "invoked": {"type": "integer"}
        }
    }));
    let (err_dig, err_val) = schema_doc(json!({"type": "object"}));

    let mut schemas = BTreeMap::new();
    for (k, v) in [
        (cfg_dig.clone(), cfg_val),
        (read_in_dig.clone(), read_in_val),
        (read_out_dig.clone(), read_out_val),
        (ns_in_dig.clone(), ns_in_val),
        (prov_in_dig.clone(), prov_in_val),
        (ok_out_dig.clone(), ok_out_val),
        (err_dig.clone(), err_val),
    ] {
        schemas.insert(k, v);
    }

    let views = json!([{
        "view": "orgpack-items",
        "capability": "orgpack.items.read.v1",
        "rows": "/items",
        "key": "/key",
        "replace": true,
        "stale_seconds": 120,
        "unavailable_seconds": 600,
        "completeness": {
            "complete": "/complete",
            "detail": "/detail"
        },
        "notifications": [{
            "id": "orgpack-item-ready",
            "key": "orgpack:{key}",
            "alert_when": [
                {"side": "previous", "field": "status", "not": "ready"},
                {"side": "current", "field": "status", "in": ["ready"]}
            ],
            "keep": ["version"],
            "message_template": "Item {key} is now ready at {version}."
        }]
    }]);
    let provides = json!([
        {
            "capability": "orgpack.items.read.v1",
            "summary": "Observe orgpack items for the declarative FoldSpec view.",
            "effect": "repeatable_read",
            "concurrency": "none",
            "leases": [],
            "when_busy": "reject",
            "cancellation": ["before_effect", "during_effect"],
            "callers": ["model", "tool"],
            "schema_in": read_in_dig,
            "schema_out": read_out_dig,
            "error_schema": err_dig,
            "max_result_bytes": 16384,
            "timeout_seconds": 20,
            "selection": {"use_when": "Reading orgpack items."},
            "prerequisites": [],
            "examples": [],
            "presentation": {
                "form": "schema",
                "renderer": null,
                "cli": {
                    "path": ["orgpack", "items"],
                    "columns": ["key", "status", "version"]
                }
            }
        },
        {
            "capability": "orgpack.deploy.v1",
            "summary": "Submit a non-replayable deployment to a QA namespace.",
            "effect": "non_replayable",
            "concurrency": "lease",
            "leases": [{
                "kind": "workflow",
                "mode": "exclusive_write",
                "names": "deploy-queue",
                "waits": true,
                "pointer": "/namespace",
                "ttl_seconds": 300
            }],
            "compensates": "orgpack.rollback.v1",
            "when_busy": "reject",
            "cancellation": ["before_effect"],
            "callers": ["tool"],
            "schema_in": ns_in_dig,
            "schema_out": ok_out_dig,
            "error_schema": err_dig,
            "max_result_bytes": 4096,
            "timeout_seconds": 30,
            "selection": {"use_when": "Submitting a deployment via CLI."},
            "prerequisites": [],
            "examples": [{"arguments": {"namespace": "staging"}}],
            "presentation": {"form": "schema", "renderer": null},
            "cli": {
                "path": ["orgpack", "deploy"],
                "positional": ["namespace"]
            }
        },
        {
            "capability": "orgpack.rollback.v1",
            "summary": "Roll back a QA namespace deployment.",
            "effect": "idempotent_write",
            "concurrency": "lease",
            "leases": [{
                "kind": "device",
                "mode": "exclusive_write",
                "names": "deploy-lock"
            }],
            "when_busy": "reject",
            "cancellation": ["before_effect"],
            "callers": ["model", "tool"],
            "schema_in": ns_in_dig,
            "schema_out": ok_out_dig,
            "error_schema": err_dig,
            "max_result_bytes": 4096,
            "timeout_seconds": 30,
            "selection": {"use_when": "Rolling back a failed deployment."},
            "prerequisites": [],
            "examples": [],
            "presentation": {"form": "schema", "renderer": null}
        },
        {
            "capability": "orgpack.provision.v1",
            "summary": "Reconcilable workspace provisioning write.",
            "effect": "reconcilable_write",
            "concurrency": "lease",
            "leases": [{
                "kind": "workspace",
                "mode": "exclusive_write",
                "names": "workspace",
                "context_scoped": true
            }],
            "when_busy": "reject",
            "cancellation": ["before_effect"],
            "callers": ["model", "tool"],
            "schema_in": prov_in_dig,
            "schema_out": ok_out_dig,
            "error_schema": err_dig,
            "max_result_bytes": 4096,
            "timeout_seconds": 20,
            "selection": {"use_when": "Provisioning a workspace."},
            "prerequisites": [],
            "examples": [],
            "presentation": {"form": "schema", "renderer": null}
        }
    ]);
    let manifest = json!({
        "bundle": PACK_ID,
        "version": version,
        "publisher": "fairlycertain",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["any"],
        "configuration": cfg_dig,
        "required_host_features": [
            "fold_views",
            "multi_role",
            "reconcilable_write",
            "host_callbacks",
            "network_role"
        ],
        "ticket_role": {
            "kind": "youtrack",
            "verbs": ["read", "search", "resolve", "link", "lookup"],
            "class": "evidence_only"
        },
        "code_role": {
            "kind": "gitlab",
            "verbs": ["resolve", "branch", "propose", "changes", "pipelines", "lookup"],
            "class": "evidence_only"
        },
        "registry_role": {
            "kind": "proget",
            "verbs": ["resolve", "observe", "publish", "lookup"],
            "class": "evidence_only"
        },
        "network_role": {
            "kind": "corp-vpn",
            "verbs": ["inspect", "establish", "verify", "release", "lookup"],
            "class": "evidence_only",
            "uses": [],
            "carries": {"protocols": ["tcp"], "dns": ["corp.internal"]},
            "owns": ["wg-corp"],
            "offers": []
        },
        "host_permissions": {
            "views": ["machines", "operations"],
            "capabilities": ["orgpack.items.read.v1"]
        },
        "views": views,
        "provides": provides,
        "requires": [],
        "optional": [],
        "secrets": [],
        "network": [],
        "devices": [],
        "permissions": []
    });
    let m_str = serde_json::to_string_pretty(&manifest).expect("json");
    let digest = sw_digest::digest::<sw_digest::Bundle>(&m_str)
        .expect("digest")
        .to_string();
    let s_str = serde_json::to_string_pretty(&schemas).expect("schemas");
    (m_str, s_str, digest)
}

fn write_bundle_dir(
    dir: &Path,
    manifest_str: &str,
    schemas_str: &str,
    exe_bytes: &[u8],
) -> installed::Installed {
    std::fs::create_dir_all(dir).expect("mkdir");
    std::fs::write(dir.join(installed::MANIFEST), manifest_str).expect("manifest");
    std::fs::write(dir.join(installed::SCHEMAS), schemas_str).expect("schemas");
    let exe_sha = sha256_hex(exe_bytes);
    let exe_path = dir.join("pack-bin");
    std::fs::write(&exe_path, exe_bytes).expect("exe");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        dir.join(installed::INSTALL),
        json!({
            "executable": "pack-bin",
            "executable_sha256": exe_sha,
            "trust": "trusted"
        })
        .to_string(),
    )
    .expect("install.json");
    installed::read(dir).expect("read installed")
}

// --- Mock Brokering & Grant Handler ----------------------------------------------------

#[derive(Debug, Default)]
struct RecordingBroker {
    declared: Mutex<Vec<String>>,
    opened: Mutex<Vec<(String, String)>>,
    closed: Mutex<Vec<String>>,
}

impl Brokering for RecordingBroker {
    fn declare(
        &self,
        principal: &str,
        _channel: &str,
        _destinations: &[Value],
    ) -> Result<(), String> {
        self.declared
            .lock()
            .expect("lock")
            .push(principal.to_owned());
        Ok(())
    }

    fn open<'a>(
        &'a self,
        principal: &'a str,
        socket: &'a Path,
    ) -> EffectFuture<'a, Result<(), String>> {
        let p = principal.to_owned();
        let s = socket.display().to_string();
        Box::pin(async move {
            self.opened.lock().expect("lock").push((p, s));
            Ok(())
        })
    }

    fn close(&self, principal: &str) {
        self.closed.lock().expect("lock").push(principal.to_owned());
    }
}

#[derive(Debug, Default)]
struct RecordingGrantHandler {
    grants: Mutex<Vec<(String, String)>>,
}

impl Execute for RecordingGrantHandler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, sw_kernel::EffectError>> {
        let principal = call.arguments["principal"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let ctx = call.context.as_str().to_owned();
        Box::pin(async move {
            self.grants
                .lock()
                .expect("lock")
                .push((ctx, principal.clone()));
            Ok(Receipt {
                provider: "access".into(),
                native: json!({"principal": principal}),
                output: Map::new(),
                summary: "granted".into(),
                resource_generation: None,
            })
        })
    }
}

#[derive(Debug)]
struct OneShotFetcher(Mutex<Option<FetchedBundle>>);

impl BundleFetcher for OneShotFetcher {
    fn fetch<'a>(
        &'a self,
        _req: &'a FetchRequest,
    ) -> EffectFuture<'a, Result<FetchedBundle, FetchError>> {
        let payload = self.0.lock().expect("lock").take();
        Box::pin(async move { payload.ok_or_else(|| FetchError::FetchFailed("no payload".into())) })
    }
}

// --- Tests -----------------------------------------------------------------------------

async fn test_two_level_content_addressed_store_coexistence() {
    let home = tempfile::Builder::new()
        .prefix("w3-store-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let bundles = home.path().join("bundles");

    // Write two distinct generations of the same bundle ID into 2-level <id>/<sha256>/ layout.
    let (m1, s1, d1) = build_broker_pack_manifest("1.0.0");
    let exe1 = script_bytes(&d1, "broker-only");
    let m1_dig: sw_digest::Digest<sw_digest::Bundle> = d1.parse().expect("d1");
    let g1 = installed::generation(&m1_dig, &sha256_hex(&exe1)).expect("g1");
    let dir1 = installed::generation_dir(&bundles, PACK_ID, &g1);
    let inst1 = write_bundle_dir(&dir1, &m1, &s1, &exe1);

    let (m2, s2, d2) = build_broker_pack_manifest("2.0.0");
    let exe2 = script_bytes(&d2, "broker-only");
    let m2_dig: sw_digest::Digest<sw_digest::Bundle> = d2.parse().expect("d2");
    let g2 = installed::generation(&m2_dig, &sha256_hex(&exe2)).expect("g2");
    // Use sha256-<hex> directory naming for the second generation to verify both forms scan.
    let dir2 = bundles
        .join(PACK_ID)
        .join(format!("sha256-{}", installed::digest_dir_name(&g2)));
    let inst2 = write_bundle_dir(&dir2, &m2, &s2, &exe2);
    assert_ne!(inst1.generation, inst2.generation);

    // Put a hidden .previous directory that MUST be skipped.
    let prev = bundles.join(PACK_ID).join(".previous");
    std::fs::create_dir_all(&prev).expect("prev");
    std::fs::write(prev.join("manifest.json"), "not-json").expect("hidden invalid");

    // Put a legacy flat bundle beside it to verify flat backward compatibility.
    let (mf, sf, _df) = build_rich_org_pack_manifest("0.9.0");
    let mf_flat = mf.replace("\"org-pack\"", "\"flat-pack\"");
    let flat_dig = sw_digest::digest::<sw_digest::Bundle>(&mf_flat)
        .expect("flat digest")
        .to_string();
    let exef = script_bytes(&flat_dig, "normal");
    let inst_flat = write_bundle_dir(&bundles.join("flat-pack"), &mf_flat, &sf, &exef);

    let (loaded, problems) = installed::load(&bundles);
    assert!(
        problems.is_empty(),
        "unexpected load problems: {problems:?}"
    );
    assert_eq!(
        loaded.len(),
        3,
        "expected 2 nested generations + 1 flat bundle"
    );
    assert!(loaded.iter().any(|i| i.generation == inst1.generation));
    assert!(loaded.iter().any(|i| i.generation == inst2.generation));
    assert!(loaded.iter().any(|i| i.generation == inst_flat.generation));

    // Verify upgrade unpacks v3 into <bundles>/<id>/<sha256_v3>/ WITHOUT deleting v1 or v2!
    std::fs::write(
        bundles.join(PACK_ID).join(installed::CURRENT),
        installed::digest_dir_name(&g1),
    )
    .expect(".current");
    let (m3, s3, d3) = build_broker_pack_manifest("3.0.0");
    let exe3 = script_bytes(&d3, "broker-only");
    let exe3_sha = sha256_hex(&exe3);
    let m3_dig: sw_digest::Digest<sw_digest::Bundle> = d3.parse().expect("d3");
    let g3 = installed::generation(&m3_dig, &exe3_sha).expect("g3");

    let state = home.path().join("state");
    let config = home.path().join("config");
    std::fs::create_dir_all(&state).expect("state");
    std::fs::create_dir_all(&config).expect("config");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let broker = Arc::new(RecordingBroker::default());
    let grant_handler = Arc::new(RecordingGrantHandler::default());
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    composer.adapter("access");
    composer.capability(sw_kernel::CapabilityDecl::new(
        CapabilityName::new(sw_names::ACCESS_GRANT_V1).expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        Effect::IdempotentWrite(grant_handler),
        "access",
    ));
    let confine = Confine {
        state: state.clone(),
        socket: state.join("sw-api.sock"),
        config: config.clone(),
        runtime: None,
        sockets: Vec::new(),
    };
    let reading = clock.clone();
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles.clone(),
            compiled: Vec::new(),
            work: state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: Some(broker),
            confine: confine.clone(),
            providers: Default::default(),
            ceilings: Default::default(),
            claim_types: None,
        },
    )
    .expect("register")
    .expect("extensions");
    composer.adapter("swd");
    let daemon_slot = composer.daemon();
    composer.capability(
        sw_extensions::upgrade::declaration(
            UpgradeSettings {
                bundles_dir: bundles.clone(),
                config_dir: config.clone(),
                work_dir: state.join("extensions"),
                confine,
                ceilings: Default::default(),
                kill_group: Arc::new(kill_group),
                now: Arc::new(move || clock.now()),
                providers: Default::default(),
                daemon: daemon_slot,
                desired_trust: BTreeMap::from([(PACK_ID.into(), Trust::Trusted)]),
                probe_timeout: Duration::from_secs(5),
                default_drain_timeout: Duration::from_secs(2),
                fetcher: crate::auto_sign_fetcher(
                    config,
                    Arc::new(OneShotFetcher(Mutex::new(Some(FetchedBundle {
                        manifest_json: m3,
                        schemas_json: s3,
                        executable_name: "pack-bin".into(),
                        executable_sha256: exe3_sha,
                        executable_bytes: exe3,
                        bundle_sig: None,
                        conformance_json: None,
                        conformance_sig: None,
                        signer: None,
                        version: "3.0.0".into(),
                        resolved_reference: Some("mock://org-pack:3.0.0".into()),
                    })))),
                ),
                modules: Some(extensions.modules().clone()),
            },
            "swd",
        )
        .expect("upgrade decl"),
    );
    let composition = composer.compose(1).expect("compose");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "w3-store-test")
                        .expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(10)),
            clock: Arc::new(SystemClock),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let up = submit(
        &daemon,
        Principal::Person("owner@host".into()),
        "upgrade-to-v3",
        sw_extensions::upgrade::CAPABILITY,
        json!({"bundle": PACK_ID}),
        ContextId::default(),
    )
    .await;
    assert_eq!(up["state"], "succeeded", "{up}");
    assert_eq!(up["output"]["to_generation"], g3.to_string());
    // v1, v2, and v3 ALL coexist under <bundles>/org-pack/!
    assert!(dir1.join("manifest.json").is_file(), "v1 must stay intact");
    assert!(dir2.join("manifest.json").is_file(), "v2 must stay intact");
    let dir3 = installed::generation_dir(&bundles, PACK_ID, &g3);
    assert!(
        dir3.join("manifest.json").is_file(),
        "v3 must unpack to <id>/<sha256>/"
    );
    assert!(
        bundles
            .join(PACK_ID)
            .join(".previous/manifest.json")
            .is_file()
    );
}

async fn test_two_context_process_and_broker_principal_isolation() {
    let home = tempfile::Builder::new()
        .prefix("w3-ctx-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let state = home.path().join("state");
    let config = home.path().join("config");
    let bundles = config.join("bundles");
    std::fs::create_dir_all(&state).expect("state");
    std::fs::create_dir_all(&bundles).expect("bundles");

    let (m_str, s_str, m_dig) = build_broker_pack_manifest("1.0.0");
    let exe = script_bytes(&m_dig, "broker-only");
    let m_digest: sw_digest::Digest<sw_digest::Bundle> = m_dig.parse().expect("digest");
    let bundle_gen = installed::generation(&m_digest, &sha256_hex(&exe)).expect("gen");
    let gen_dir = installed::generation_dir(&bundles, PACK_ID, &bundle_gen);
    let inst = write_bundle_dir(&gen_dir, &m_str, &s_str, &exe);
    assert!(inst.manifest.is_context_isolated());

    let personal: ContextId = "personal".parse().expect("personal");
    let acme: ContextId = "acme".parse().expect("acme");
    assert_eq!(
        broker_principal(&inst, Some(&personal)),
        format!("bundle:{PACK_ID}@{}#ctx:personal", inst.executable_sha256)
    );
    assert_eq!(
        broker_principal(&inst, Some(&acme)),
        format!("bundle:{PACK_ID}@{}#ctx:acme", inst.executable_sha256)
    );
    assert_eq!(
        broker_principal(&inst, Some(&ContextId::default())),
        format!("bundle:{PACK_ID}@{}", inst.executable_sha256)
    );

    let broker = Arc::new(RecordingBroker::default());
    let grant_handler = Arc::new(RecordingGrantHandler::default());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    composer.adapter("access");
    composer.capability(sw_kernel::CapabilityDecl::new(
        CapabilityName::new(sw_names::ACCESS_GRANT_V1).expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        Effect::IdempotentWrite(grant_handler.clone()),
        "access",
    ));
    let reading = clock.clone();
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles,
            compiled: Vec::new(),
            work: state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: Some(broker.clone()),
            confine: Confine {
                state: state.clone(),
                socket: state.join("sw-api.sock"),
                config,
                runtime: None,
                sockets: Vec::new(),
            },
            providers: Default::default(),
            ceilings: Default::default(),
            claim_types: None,
        },
    )
    .expect("register")
    .expect("extensions");

    let composition = composer.compose(1).expect("compose");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "w3-ctx-test").expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(20)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    // Start module in Context: personal.
    let start_res = submit(
        &daemon,
        Principal::Daemon(daemon.info().id),
        "start-personal",
        sw_kernel::bundle::START,
        json!({"bundle": PACK_ID, "digest": bundle_gen.to_string()}),
        personal.clone(),
    )
    .await;
    assert_eq!(start_res["state"], "succeeded", "{start_res}");

    // Invoke twice in Context: personal (reuses the same process -> invoked 1 then 2),
    // then invoke identical bundle bytes in Context: acme (isolated process -> invoked 1
    // with a distinct broker socket path). Inside bwrap --unshare-pid each isolated process
    // sees PID 2 in its own PID namespace, so per-process state (`invoked`) and the private
    // broker socket path prove live process isolation cleanly.
    let res_personal_1 = submit(
        &daemon,
        Principal::Person("owner@host".into()),
        "whoami-personal-1",
        "orgpack.whoami.v1",
        json!({}),
        personal.clone(),
    )
    .await;
    assert_eq!(res_personal_1["state"], "succeeded", "{res_personal_1}");

    let res_personal_2 = submit(
        &daemon,
        Principal::Person("owner@host".into()),
        "whoami-personal-2",
        "orgpack.whoami.v1",
        json!({}),
        personal.clone(),
    )
    .await;
    assert_eq!(res_personal_2["state"], "succeeded", "{res_personal_2}");

    let res_acme = submit(
        &daemon,
        Principal::Person("owner@host".into()),
        "whoami-acme",
        "orgpack.whoami.v1",
        json!({}),
        acme.clone(),
    )
    .await;
    assert_eq!(res_acme["state"], "succeeded", "{res_acme}");

    assert_eq!(res_personal_1["output"]["invoked"], 1);
    assert_eq!(res_personal_2["output"]["invoked"], 2);
    assert_eq!(
        res_personal_1["output"]["broker"], res_personal_2["output"]["broker"],
        "same Context must reuse its own live process"
    );
    assert_eq!(
        res_acme["output"]["invoked"], 1,
        "acme MUST run an isolated live process with fresh process state"
    );
    assert_eq!(res_personal_1["output"]["context"], "personal");
    assert_eq!(res_acme["output"]["context"], "acme");
    assert_ne!(
        res_personal_1["output"]["broker"], res_acme["output"]["broker"],
        "each Context process must have its own broker socket"
    );

    let key_personal = ProcessKey::scoped(bundle_gen, personal.clone(), None);
    let key_acme = ProcessKey::scoped(bundle_gen, acme.clone(), None);
    let keys = extensions.modules().process_keys();
    assert!(keys.contains(&key_personal), "{keys:?}");
    assert!(keys.contains(&key_acme), "{keys:?}");
    assert_eq!(
        extensions.modules().process_principal(&key_personal),
        Some(format!(
            "bundle:{PACK_ID}@{}#ctx:personal",
            inst.executable_sha256
        ))
    );
    assert_eq!(
        extensions.modules().process_principal(&key_acme),
        Some(format!(
            "bundle:{PACK_ID}@{}#ctx:acme",
            inst.executable_sha256
        ))
    );

    let grants = grant_handler.grants.lock().expect("lock").clone();
    assert!(
        grants
            .iter()
            .any(|(c, p)| c == "personal" && p.ends_with("#ctx:personal"))
    );
    assert!(
        grants
            .iter()
            .any(|(c, p)| c == "acme" && p.ends_with("#ctx:acme"))
    );
    let declared = broker.declared.lock().expect("lock").clone();
    assert!(declared.iter().any(|p| p.ends_with("#ctx:personal")));
    assert!(declared.iter().any(|p| p.ends_with("#ctx:acme")));
}

async fn test_manifest_fidelity_multi_role_and_fold_views() {
    let (m_str, s_str, m_dig) = build_rich_org_pack_manifest("1.0.0");
    let schemas: BTreeMap<String, Value> = serde_json::from_str(&s_str).expect("schemas");
    let manifest = Manifest::read(&m_str, &schemas).expect("rich multi-role manifest loads");
    assert!(
        manifest.warnings.is_empty(),
        "recognized Wave-3 extension fields must emit zero warnings: {:?}",
        manifest.warnings
    );
    assert_eq!(
        manifest.ticket_role().expect("ticket_role").describe.kind,
        "youtrack"
    );
    assert_eq!(
        manifest.code_role().expect("code_role").describe.kind,
        "gitlab"
    );
    assert_eq!(
        manifest
            .registry_role()
            .expect("registry_role")
            .describe
            .kind,
        "proget"
    );
    assert_eq!(
        manifest.network_role().expect("network_role").describe.kind,
        "corp-vpn"
    );
    assert!(
        manifest.is_context_isolated(),
        "host_permissions triggers Context isolation"
    );
    assert_eq!(manifest.views().len(), 1);
    assert_eq!(manifest.views()[0].fold.view, "orgpack-items");
    assert_eq!(manifest.notification_rules().len(), 1);
    assert_eq!(manifest.notification_rules()[0].id, "orgpack-item-ready");

    // Verify stateless bundle without destinations or host_permissions shares ProcessKey.
    let stateless_json = json!({
        "bundle": "stateless-net",
        "version": "1.0.0",
        "publisher": "fairlycertain",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["any"],
        "configuration": manifest.manifest.configuration,
        "network_role": {
            "kind": "wg",
            "verbs": ["verify"],
            "class": "evidence_only",
            "uses": [],
            "carries": {"protocols": ["tcp"], "dns": []},
            "owns": ["wg0"],
            "offers": []
        },
        "provides": [],
        "requires": [],
        "optional": [],
        "secrets": [],
        "network": [],
        "devices": [],
        "permissions": []
    });
    let stateless = Manifest::read(&stateless_json.to_string(), &schemas).expect("stateless");
    assert!(!stateless.is_context_isolated());
    let shared_key = ProcessKey::for_manifest(
        stateless.digest,
        &stateless,
        &"acme".parse().expect("ctx"),
        None,
    );
    assert_eq!(shared_key, ProcessKey::shared(stateless.digest));

    // Boot a real Daemon with this org pack to verify CapabilityDecl wiring + FoldSpec View!
    let home = tempfile::Builder::new()
        .prefix("w3-rich-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let state = home.path().join("state");
    let config = home.path().join("config");
    let bundles = config.join("bundles");
    std::fs::create_dir_all(&state).expect("state");
    std::fs::create_dir_all(&bundles).expect("bundles");

    let exe = script_bytes(&m_dig, "normal");
    let m_digest: sw_digest::Digest<sw_digest::Bundle> = m_dig.parse().expect("digest");
    let bundle_gen = installed::generation(&m_digest, &sha256_hex(&exe)).expect("gen");
    write_bundle_dir(
        &installed::generation_dir(&bundles, PACK_ID, &bundle_gen),
        &m_str,
        &s_str,
        &exe,
    );

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    let reading = clock.clone();
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles,
            compiled: Vec::new(),
            work: state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: None,
            confine: Confine {
                state: state.clone(),
                socket: state.join("sw-api.sock"),
                config,
                runtime: None,
                sockets: Vec::new(),
            },
            providers: Default::default(),
            ceilings: Default::default(),
            claim_types: None,
        },
    )
    .expect("register")
    .expect("extensions");

    // Inspect built CapabilityDecls directly.
    let bundle = extensions
        .source()
        .bundle(&bundle_gen)
        .expect("bundle decls");
    let by_name = |cap: &str| {
        bundle
            .decls
            .iter()
            .find(|d| d.name.as_str() == cap)
            .expect(cap)
    };
    let deploy = by_name("orgpack.deploy.v1");
    assert_eq!(deploy.class(), EffectClass::NonReplayable);
    assert_eq!(
        deploy.compensates().map(CapabilityName::as_str),
        Some("orgpack.rollback.v1")
    );
    assert!(
        deploy.describe.daemon_run(),
        "tool-only callers must set NEVER_DIRECTLY"
    );
    assert_eq!(
        deploy.describe.cli.as_ref().and_then(|c| c.path.as_deref()),
        Some(["orgpack".to_owned(), "deploy".to_owned()].as_slice())
    );
    assert_eq!(
        deploy
            .describe
            .cli
            .as_ref()
            .map(|c| c.positional.as_slice()),
        Some(["namespace".to_owned()].as_slice())
    );
    assert_eq!(deploy.leases.len(), 1);
    assert_eq!(deploy.leases[0].kind, ResourceKind::Workflow);
    assert!(
        matches!(&deploy.leases[0].on, LeaseOn::Member(p) if p == "/namespace"),
        "{:?}",
        deploy.leases[0].on
    );
    assert!(deploy.leases[0].waits);
    assert_eq!(deploy.leases[0].scope, LeaseScope::Context);

    let rollback = by_name("orgpack.rollback.v1");
    assert_eq!(rollback.leases.len(), 1);
    assert_eq!(rollback.leases[0].kind, ResourceKind::Device);
    assert_eq!(rollback.leases[0].scope, LeaseScope::Host);

    let read_items = by_name("orgpack.items.read.v1");
    assert!(!read_items.describe.daemon_run());
    assert!(read_items.publishes.contains(&"orgpack-items".to_owned()));
    assert_eq!(
        read_items
            .describe
            .cli
            .as_ref()
            .map(|c| c.columns.as_slice()),
        Some(["key".to_owned(), "status".to_owned(), "version".to_owned()].as_slice())
    );

    let provision = by_name("orgpack.provision.v1");
    assert_eq!(provision.class(), EffectClass::ReconcilableWrite);
    assert!(!provision.interruptible);

    // Open kernel and verify declarative FoldSpec View + registry View rows.
    let composition = composer.compose(1).expect("compose");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "w3-rich-test").expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(30)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let start_res = submit(
        &daemon,
        Principal::Daemon(daemon.info().id),
        "start-rich",
        sw_kernel::bundle::START,
        json!({"bundle": PACK_ID, "digest": bundle_gen.to_string()}),
        ContextId::default(),
    )
    .await;
    assert_eq!(start_res["state"], "succeeded", "{start_res}");

    // Verify registry View surfaces CliHint, compensates, leases, and callable filtering.
    let mut domain_args = BTreeMap::new();
    domain_args.insert("domain".into(), "orgpack".into());
    let reg_all = daemon
        .view(ViewRequest {
            view: "registry".into(),
            arguments: domain_args.clone(),
            ..ViewRequest::default()
        })
        .await
        .expect("registry");
    let deploy_row = reg_all
        .rows
        .iter()
        .find(|r| r["capability"] == "orgpack.deploy.v1")
        .expect("deploy row");
    assert_eq!(deploy_row["compensates"], "orgpack.rollback.v1");
    assert_eq!(deploy_row["cli"]["path"], json!(["orgpack", "deploy"]));
    assert_eq!(deploy_row["cli"]["positional"], json!(["namespace"]));

    let mut callable_args = domain_args;
    callable_args.insert("callable".into(), "true".into());
    let reg_callable = daemon
        .view(ViewRequest {
            view: "registry".into(),
            arguments: callable_args,
            ..ViewRequest::default()
        })
        .await
        .expect("callable registry");
    assert!(
        reg_callable
            .rows
            .iter()
            .any(|r| r["capability"] == "orgpack.items.read.v1")
    );
    assert!(
        !reg_callable
            .rows
            .iter()
            .any(|r| r["capability"] == "orgpack.deploy.v1"),
        "tool-only capability must be excluded when callable=true"
    );

    // Invoke orgpack.items.read.v1 and read the kernel-evaluated FoldSpec View!
    let read_res = submit(
        &daemon,
        Principal::Person("owner@host".into()),
        "read-items-1",
        "orgpack.items.read.v1",
        json!({}),
        ContextId::default(),
    )
    .await;
    assert_eq!(read_res["state"], "succeeded", "{read_res}");

    let view = daemon
        .view(ViewRequest {
            view: "orgpack-items".into(),
            ..ViewRequest::default()
        })
        .await
        .expect("orgpack-items view");
    assert_eq!(
        view.rows.len(),
        2,
        "declarative FoldSpec view must fold rows in kernel"
    );
    assert!(
        view.rows
            .iter()
            .any(|r| r["key"] == "qa-1" && r["current"]["status"] == "ready"),
        "{:?}",
        view.rows
    );
    assert!(
        view.rows
            .iter()
            .any(|r| r["key"] == "qa-2" && r["current"]["status"] == "deploying"),
        "{:?}",
        view.rows
    );
}

async fn test_reconcilable_write_rpc_and_crash_unknown_fallback() {
    let home = tempfile::Builder::new()
        .prefix("w3-rec-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let state = home.path().join("state");
    let config = home.path().join("config");
    let bundles = config.join("bundles");
    std::fs::create_dir_all(&state).expect("state");
    std::fs::create_dir_all(&bundles).expect("bundles");

    let (m_str, s_str, m_dig) = build_rich_org_pack_manifest("1.0.0");
    let exe = script_bytes(&m_dig, "normal");
    let m_digest: sw_digest::Digest<sw_digest::Bundle> = m_dig.parse().expect("digest");
    let bundle_gen = installed::generation(&m_digest, &sha256_hex(&exe)).expect("gen");
    write_bundle_dir(
        &installed::generation_dir(&bundles, PACK_ID, &bundle_gen),
        &m_str,
        &s_str,
        &exe,
    );

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    let reading = clock.clone();
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles,
            compiled: Vec::new(),
            work: state.join("extensions"),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: None,
            confine: Confine {
                state: state.clone(),
                socket: state.join("sw-api.sock"),
                config,
                runtime: None,
                sockets: Vec::new(),
            },
            providers: Default::default(),
            ceilings: Default::default(),
            claim_types: None,
        },
    )
    .expect("register")
    .expect("extensions");

    let composition = composer.compose(1).expect("compose");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "w3-rec-test").expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(40)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let bundle = extensions.source().bundle(&bundle_gen).expect("bundle");
    let provision = bundle
        .decls
        .iter()
        .find(|d| d.name.as_str() == "orgpack.provision.v1")
        .expect("provision decl");
    let Effect::ReconcilableWrite(handler) = &provision.effect else {
        panic!("expected ReconcilableWrite effect");
    };

    let make_call = |case_name: &str| {
        let op = OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 99);
        let fence: Fence = serde_json::from_value(json!(1)).expect("fence");
        let attempt = Attempt {
            operation: op,
            restart: RestartCount::ZERO,
            fence,
        };
        let daemon_id = DaemonIdentity::alone(daemon.info().id);
        let cap = CapabilityName::new("orgpack.provision.v1").expect("cap");
        let key = IntentKey::new(format!("rec-{case_name}")).expect("key");
        let args = json!({"workspace": "ws-1", "reconcile_case": case_name});
        let ctx = ContextId::default();
        (attempt, daemon_id, cap, key, args, ctx)
    };

    // Before module is started: reconcile MUST return Disposition::Unknown without re-sending a write.
    {
        let (attempt, daemon_id, cap, key, args, ctx) = make_call("completed");
        let call = EffectCall {
            attempt: &attempt,
            daemon: &daemon_id,
            capability: &cap,
            arguments: &args,
            provider: PACK_ID,
            fences: &[],
            children: &[],
            key: &key,
            accepted: jiff::Timestamp::UNIX_EPOCH,
            leases: &[],
            steps: &[],
            missing: &[],
            delegation: None,
            context: &ctx,
        };
        let disp = handler.reconcile(call).await.expect("reconcile stopped");
        assert!(matches!(disp, Disposition::Unknown { .. }), "{disp:?}");
    }

    // Start module and test all JSON-RPC reconcile outcomes.
    let start_res = submit(
        &daemon,
        Principal::Daemon(daemon.info().id),
        "start-rec",
        sw_kernel::bundle::START,
        json!({"bundle": PACK_ID, "digest": bundle_gen.to_string()}),
        ContextId::default(),
    )
    .await;
    assert_eq!(start_res["state"], "succeeded", "{start_res}");

    for case_name in ["completed", "pending", "absent", "absent_unproven", "crash"] {
        let (attempt, daemon_id, cap, key, args, ctx) = make_call(case_name);
        let call = EffectCall {
            attempt: &attempt,
            daemon: &daemon_id,
            capability: &cap,
            arguments: &args,
            provider: PACK_ID,
            fences: &[],
            children: &[],
            key: &key,
            accepted: jiff::Timestamp::UNIX_EPOCH,
            leases: &[],
            steps: &[],
            missing: &[],
            delegation: None,
            context: &ctx,
        };
        let disp = handler.reconcile(call).await.expect("reconcile");
        match case_name {
            "completed" => match disp {
                Disposition::Completed { outcome, .. } => {
                    assert_eq!(outcome.summary, "reconciled completed");
                    assert_eq!(outcome.resource_generation, Some(7));
                }
                other => panic!("expected Completed, got {other:?}"),
            },
            "pending" => match disp {
                Disposition::Pending { retry, .. } => {
                    assert_eq!(retry.as_secs(), 3);
                }
                other => panic!("expected Pending, got {other:?}"),
            },
            "absent" => match disp {
                Disposition::Absent { proof, .. } => {
                    assert_eq!(proof.as_str(), "rev-42");
                }
                other => panic!("expected Absent, got {other:?}"),
            },
            "absent_unproven" | "crash" => {
                assert!(
                    matches!(disp, Disposition::Unknown { .. }),
                    "case {case_name} must fall back to Unknown: {disp:?}"
                );
            }
            _ => unreachable!(),
        }
    }
}

fn test_confinement_matrix_reason_codes() {
    assert!(Confine::check_matrix(Mechanism::Bwrap, Tier::First, false).is_ok());
    assert!(Confine::check_matrix(Mechanism::Bwrap, Tier::Second, true).is_ok());
    assert!(Confine::check_matrix(Mechanism::SandboxExec, Tier::First, false).is_ok());
    let err = Confine::check_matrix(Mechanism::SandboxExec, Tier::Second, false)
        .expect_err("macOS Tier-2 must refuse");
    assert_eq!(err.reason, CONFINEMENT_UNSUPPORTED_HOST);
    assert_eq!(
        sw_extensions::host::CONFINEMENT_UNSUPPORTED_HOST,
        CONFINEMENT_UNSUPPORTED_HOST
    );
}
