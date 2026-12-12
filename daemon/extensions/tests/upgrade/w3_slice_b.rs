//! Wave-3 Slice W3-B integration tests:
//! 1) `limits.in_flight = 1` bundle calling `host.view` and `host.invoke` over Bundle Protocol 2
//!    under real `bwrap` confinement (`/dev/null`-masked daemon socket!) with zero deadlock;
//! 2) `host_permissions` enforcement (`SW_HOST_PERMISSION_DENIED`), unforgeable `call_token`
//!    binding, anti-spoof context checks, and `(parent_op, call_key)` lost-reply dedup on
//!    `NonReplayable` child steps;
//! 3) Leaf write-Lease rule & unfenced ancestor Lease borrowing across `host.invoke`;
//! 4) Two-Context (`personal` vs. `acme`) isolation and durable monotonic `host.cursor.read` /
//!    `host.cursor.ack` persisting across bundle process restarts with `0` local files written.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_bundle::frame::{self, CallError, Conn};
use sw_compute::{Clock, SystemClock};
use sw_core::{Composer, DriverConfig, Open, Started, driver};
use sw_extensions::confine::Confine;
use sw_extensions::installed;
use sw_extensions::{ProcessKey, Settings};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityName, ContextId, Intent, IntentKey, KernelConfig, OperationId, Principal, RngIds,
    Submitted,
};
use tokio::io::BufReader;

const CB_BUNDLE: &str = "cb-pack";

pub(crate) fn run_cb_subprocess_from_args(args: &[String]) -> i32 {
    let digest = args.get(2).cloned().unwrap_or_default();
    run_cb_subprocess(&digest)
}

pub(crate) async fn run_all() {
    test_in_flight_one_host_callbacks_permissions_dedup_and_leaf_lease().await;
    eprintln!("test in_flight_one_host_callbacks_permissions_dedup_and_leaf_lease ... ok");
    test_context_isolation_and_durable_cursors_across_restart().await;
    eprintln!("test context_isolation_and_durable_cursors_across_restart ... ok");
}

// --- Subprocess implementation ---------------------------------------------------------

fn rpc_reason(err: CallError) -> String {
    match err {
        CallError::Answered(rpc) => rpc
            .data
            .as_ref()
            .map(|d| d.reason.clone())
            .unwrap_or_else(|| rpc.message.clone()),
        other => other.to_string(),
    }
}

fn run_cb_subprocess(digest: &str) -> i32 {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let digest = digest.to_owned();
    rt.block_on(async move {
        let (conn, mut inbox) = Conn::open(BufReader::new(tokio::io::stdin()), tokio::io::stdout());
        let pid = std::process::id();
        let boot_dir = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let non_replayable_runs = Arc::new(AtomicU64::new(0));
        let child_read_runs = Arc::new(AtomicU64::new(0));
        let child_write_runs = Arc::new(AtomicU64::new(0));

        while let Some(req) = inbox.requests.recv().await {
            match req.method.as_str() {
                frame::HELLO => {
                    let _ = conn.answer(
                        req.id,
                        Ok(json!({
                            "protocol": 2,
                            "bundle": digest,
                            "capabilities": [
                                "cbpack.child-read.v1",
                                "cbpack.child-write.v1",
                                "cbpack.cursor-probe.v1",
                                "cbpack.forbidden.v1",
                                "cbpack.non-replayable.v1",
                                "cbpack.parent.v1",
                                "cbpack.parent-write.v1",
                                "cbpack.sibling-other-write.v1"
                            ],
                        })),
                    );
                }
                frame::PROBE => {
                    let _ = conn.answer(req.id, Ok(json!({"ready": true})));
                }
                frame::INVOKE => {
                    let conn = conn.clone();
                    let boot_dir = boot_dir.clone();
                    let non_replayable_runs = Arc::clone(&non_replayable_runs);
                    let child_read_runs = Arc::clone(&child_read_runs);
                    let child_write_runs = Arc::clone(&child_write_runs);
                    // Spawn per-invoke handler so sibling host.invoke callbacks on the same
                    // process can be served concurrently while the parent awaits its reply.
                    tokio::spawn(async move {
                        let answer = handle_invoke_in_sub(
                            &conn,
                            pid,
                            &boot_dir,
                            &req.params,
                            &non_replayable_runs,
                            &child_read_runs,
                            &child_write_runs,
                        )
                        .await;
                        let _ = conn.answer(req.id, answer);
                    });
                }
                _ => {}
            }
        }
    });
    0
}

async fn handle_invoke_in_sub(
    conn: &Conn,
    pid: u32,
    boot_dir: &str,
    params: &Value,
    non_replayable_runs: &AtomicU64,
    child_read_runs: &AtomicU64,
    child_write_runs: &AtomicU64,
) -> Result<Value, frame::RpcError> {
    let fail = |msg: String| frame::RpcError {
        code: frame::FAILED,
        message: msg.clone(),
        data: Some(Box::new(frame::Detail {
            code: "failed".into(),
            reason: "SW_EFFECT_FAILED".into(),
            message: msg,
            ..frame::Detail::default()
        })),
    };
    let cap = params["capability"].as_str().unwrap_or_default();
    let token = params["call_token"].as_str().unwrap_or_default().to_owned();
    let args = &params["arguments"];

    match cap {
        "cbpack.child-read.v1" => {
            let n = child_read_runs.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(json!({
                "data": {"pid": pid, "runs": n, "echo": args["note"].as_str().unwrap_or("ok")},
                "summary": format!("child_read #{n}")
            }))
        }
        "cbpack.child-write.v1" => {
            let n = child_write_runs.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(json!({
                "data": {"pid": pid, "runs": n, "target": args["target"].as_str().unwrap_or_default()},
                "summary": format!("child_write #{n}")
            }))
        }
        "cbpack.sibling-other-write.v1" => Ok(json!({
            "data": {"pid": pid, "other": args["other"].as_str().unwrap_or_default()},
            "summary": "sibling_other_write"
        })),
        "cbpack.forbidden.v1" => Ok(json!({"data": {"forbidden": true}, "summary": "forbidden"})),
        "cbpack.non-replayable.v1" => {
            let n = non_replayable_runs.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(json!({
                "data": {"pid": pid, "executed_count": n, "tag": args["tag"].as_str().unwrap_or_default()},
                "summary": format!("non_replayable #{n}")
            }))
        }
        "cbpack.parent.v1" => {
            let socket_path = args["daemon_socket"].as_str().unwrap_or_default();
            let socket_blocked = if socket_path.is_empty() {
                true
            } else {
                tokio::net::UnixStream::connect(socket_path).await.is_err()
            };

            let modules_view = conn
                .call(
                    frame::HOST_VIEW,
                    json!({"call_token": token, "view": "modules"}),
                )
                .await
                .map_err(|e| fail(format!("host.view modules failed: {e}")))?;
            let modules_rows = modules_view["rows"]
                .as_array()
                .map_or(0, std::vec::Vec::len);

            let denied_view = match conn
                .call(
                    frame::HOST_VIEW,
                    json!({"call_token": token, "view": "machines"}),
                )
                .await
            {
                Ok(v) => return Err(fail(format!("undeclared view succeeded: {v}"))),
                Err(e) => rpc_reason(e),
            };

            let forged_token = match conn
                .call(
                    frame::HOST_VIEW,
                    json!({"call_token": "ct_forged_0000", "view": "modules"}),
                )
                .await
            {
                Ok(v) => return Err(fail(format!("forged token succeeded: {v}"))),
                Err(e) => rpc_reason(e),
            };

            let missing_token = match conn
                .call(frame::HOST_VIEW, json!({"view": "modules"}))
                .await
            {
                Ok(v) => return Err(fail(format!("missing token succeeded: {v}"))),
                Err(e) => rpc_reason(e),
            };

            let spoofed_ctx = match conn
                .call(
                    frame::HOST_VIEW,
                    json!({"call_token": token, "view": "modules", "context": "acme"}),
                )
                .await
            {
                Ok(v) => return Err(fail(format!("spoofed ctx succeeded: {v}"))),
                Err(e) => rpc_reason(e),
            };

            let sibling = conn
                .call(
                    frame::HOST_INVOKE,
                    json!({
                        "call_token": token,
                        "capability": "cbpack.child-read.v1",
                        "key": "sibling-read-1",
                        "arguments": {"note": "from-parent"}
                    }),
                )
                .await
                .map_err(|e| fail(format!("sibling host.invoke failed: {e}")))?;

            let denied_cap = match conn
                .call(
                    frame::HOST_INVOKE,
                    json!({
                        "call_token": token,
                        "capability": "cbpack.forbidden.v1",
                        "key": "forbidden-1",
                        "arguments": {}
                    }),
                )
                .await
            {
                Ok(v) => return Err(fail(format!("undeclared cap succeeded: {v}"))),
                Err(e) => rpc_reason(e),
            };

            let nr_first = conn
                .call(
                    frame::HOST_INVOKE,
                    json!({
                        "call_token": token,
                        "capability": "cbpack.non-replayable.v1",
                        "key": "once-step-1",
                        "arguments": {"tag": "alpha"}
                    }),
                )
                .await
                .map_err(|e| fail(format!("nr_first failed: {e}")))?;
            let nr_retry = conn
                .call(
                    frame::HOST_INVOKE,
                    json!({
                        "call_token": token,
                        "capability": "cbpack.non-replayable.v1",
                        "key": "once-step-1",
                        "arguments": {"tag": "alpha"}
                    }),
                )
                .await
                .map_err(|e| fail(format!("nr_retry failed: {e}")))?;

            Ok(json!({
                "data": {
                    "pid": pid,
                    "socket_blocked": socket_blocked,
                    "modules_rows": modules_rows,
                    "denied_view": denied_view,
                    "forged_token": forged_token,
                    "missing_token": missing_token,
                    "spoofed_ctx": spoofed_ctx,
                    "sibling": sibling,
                    "denied_cap": denied_cap,
                    "nr_first": nr_first,
                    "nr_retry": nr_retry,
                    "nr_exec_count": non_replayable_runs.load(Ordering::SeqCst),
                },
                "summary": "parent callback suite passed"
            }))
        }
        "cbpack.parent-write.v1" => {
            let target = args["target"].as_str().unwrap_or("box-1");
            let read_ok = conn
                .call(
                    frame::HOST_INVOKE,
                    json!({
                        "call_token": token,
                        "capability": "cbpack.child-read.v1",
                        "key": "under-write-read",
                        "arguments": {"note": target}
                    }),
                )
                .await
                .map_err(|e| fail(format!("read_ok failed: {e}")))?;

            let borrow_ok = conn
                .call(
                    frame::HOST_INVOKE,
                    json!({
                        "call_token": token,
                        "capability": "cbpack.child-write.v1",
                        "key": "under-write-borrow",
                        "arguments": {"target": target}
                    }),
                )
                .await
                .map_err(|e| fail(format!("borrow_ok failed: {e}")))?;

            let other_denied = match conn
                .call(
                    frame::HOST_INVOKE,
                    json!({
                        "call_token": token,
                        "capability": "cbpack.sibling-other-write.v1",
                        "key": "under-write-other",
                        "arguments": {"other": "box-2"}
                    }),
                )
                .await
            {
                Ok(v) => return Err(fail(format!("other_denied succeeded: {v}"))),
                Err(e) => rpc_reason(e),
            };

            let unleased_denied = match conn
                .call(
                    frame::HOST_INVOKE,
                    json!({
                        "call_token": token,
                        "capability": "cbpack.non-replayable.v1",
                        "key": "under-write-unleased",
                        "arguments": {"tag": "blocked"}
                    }),
                )
                .await
            {
                Ok(v) => return Err(fail(format!("unleased_denied succeeded: {v}"))),
                Err(e) => rpc_reason(e),
            };

            Ok(json!({
                "data": {
                    "read_ok": read_ok,
                    "borrow_ok": borrow_ok,
                    "other_denied": other_denied,
                    "unleased_denied": unleased_denied,
                },
                "summary": "parent_write lease suite passed"
            }))
        }
        "cbpack.cursor-probe.v1" => {
            let mode = args["mode"].as_str().unwrap_or("read");
            let stream = args["stream"].as_str().unwrap_or("events");
            let mut private_files: Vec<String> = std::fs::read_dir(".")
                .map_err(|e| fail(format!("read_dir: {e}")))?
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            private_files.sort();

            if mode == "write_and_check" {
                let before = conn
                    .call(
                        frame::HOST_CURSOR_READ,
                        json!({"call_token": token, "stream": stream}),
                    )
                    .await
                    .map_err(|e| fail(format!("cursor read before: {e}")))?;
                let ack1 = conn
                    .call(
                        frame::HOST_CURSOR_ACK,
                        json!({
                            "call_token": token,
                            "stream": stream,
                            "seq": args["seq1"].as_u64().unwrap_or(10),
                            "cursor": args["cursor1"].as_str()
                        }),
                    )
                    .await
                    .map_err(|e| fail(format!("cursor ack 1: {e}")))?;
                let regress_err = if args["test_regress"].as_bool().unwrap_or(false) {
                    match conn
                        .call(
                            frame::HOST_CURSOR_ACK,
                            json!({
                                "call_token": token,
                                "stream": stream,
                                "seq": args["seq1"].as_u64().unwrap_or(10).saturating_sub(1),
                                "reset": false
                            }),
                        )
                        .await
                    {
                        Ok(v) => return Err(fail(format!("regress succeeded: {v}"))),
                        Err(e) => Some(rpc_reason(e)),
                    }
                } else {
                    None
                };
                let ack2 = if let Some(seq2) = args["seq2"].as_u64() {
                    Some(
                        conn.call(
                            frame::HOST_CURSOR_ACK,
                            json!({
                                "call_token": token,
                                "stream": stream,
                                "seq": seq2,
                                "cursor": args["cursor2"].as_str()
                            }),
                        )
                        .await
                        .map_err(|e| fail(format!("cursor ack 2: {e}")))?,
                    )
                } else {
                    None
                };
                let gens_view = conn
                    .call(
                        frame::HOST_VIEW,
                        json!({"call_token": token, "view": "generations"}),
                    )
                    .await
                    .map_err(|e| fail(format!("generations view: {e}")))?;
                let visible_op_ids: Vec<String> = gens_view["rows"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|row| row["operations"].as_array().into_iter().flatten())
                    .filter_map(|o| o.get("id").and_then(Value::as_str).map(str::to_owned))
                    .collect();
                Ok(json!({
                    "data": {
                        "pid": pid,
                        "boot_dir": boot_dir,
                        "before": before,
                        "ack1": ack1,
                        "regress_err": regress_err,
                        "ack2": ack2,
                        "visible_op_ids": visible_op_ids,
                        "private_files": private_files,
                    },
                    "summary": format!("cursor write pid={pid}")
                }))
            } else {
                let current = conn
                    .call(
                        frame::HOST_CURSOR_READ,
                        json!({"call_token": token, "stream": stream}),
                    )
                    .await
                    .map_err(|e| fail(format!("cursor read: {e}")))?;
                Ok(json!({
                    "data": {
                        "pid": pid,
                        "boot_dir": boot_dir,
                        "current": current,
                        "private_files": private_files,
                    },
                    "summary": format!("cursor read pid={pid}")
                }))
            }
        }
        _ => Ok(json!({"data": {}, "summary": "unknown"})),
    }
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

fn script_bytes(digest: &str) -> Vec<u8> {
    let me = std::env::current_exe().expect("current_exe");
    format!(
        "#!/bin/sh\nexec '{}' --host-cb-subprocess '{digest}'\n",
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
            ["default", "personal", "acme"]
                .into_iter()
                .map(|ctx| SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: ctx.parse().expect("ctx"),
                })
                .collect(),
        )
        .expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

fn build_cb_bundle() -> (String, String, String) {
    let (cfg_dig, cfg_val) = schema_doc(json!({"type": "object"}));
    let (any_in_dig, any_in_val) = schema_doc(json!({
        "type": "object",
        "additionalProperties": true
    }));
    let (target_in_dig, target_in_val) = schema_doc(json!({
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
        "additionalProperties": true
    }));
    let (other_in_dig, other_in_val) = schema_doc(json!({
        "type": "object",
        "properties": {"other": {"type": "string"}},
        "required": ["other"],
        "additionalProperties": true
    }));
    let (out_dig, out_val) = schema_doc(json!({
        "type": "object",
        "additionalProperties": true
    }));
    let (err_dig, err_val) = schema_doc(json!({
        "type": "object",
        "properties": {"reason": {"type": "string"}, "message": {"type": "string"}}
    }));
    let schemas = json!({
        cfg_dig.clone(): cfg_val,
        any_in_dig.clone(): any_in_val,
        target_in_dig.clone(): target_in_val,
        other_in_dig.clone(): other_in_val,
        out_dig.clone(): out_val,
        err_dig.clone(): err_val,
    });

    let cap_entry = |name: &str, effect: &str, in_dig: &str, leases: Value| {
        let concurrency = if leases.as_array().is_some_and(|a| !a.is_empty()) {
            "lease"
        } else {
            "none"
        };
        let cancellation = if effect == "repeatable_read" {
            json!(["before_effect", "during_effect"])
        } else {
            json!(["before_effect"])
        };
        json!({
            "capability": name,
            "summary": format!("test {name}"),
            "effect": effect,
            "concurrency": concurrency,
            "schema_in": in_dig,
            "schema_out": out_dig,
            "error_schema": err_dig,
            "max_result_bytes": 65536,
            "timeout_seconds": 30,
            "when_busy": "reject",
            "steerable": [],
            "cancellation": cancellation,
            "leases": leases,
            "callers": ["model", "tool"],
            "prerequisites": [],
            "selection": {"use_when": format!("test {name}")},
            "examples": [{"name": "ex", "arguments": {"target": "box-1", "other": "box-2"}}],
            "presentation": {"form": "schema", "renderer": null}
        })
    };

    let manifest = json!({
        "bundle": CB_BUNDLE,
        "version": "1.0.0",
        "publisher": "test",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "configuration": cfg_dig,
        "platforms": ["linux/amd64", "linux/arm64", "darwin/arm64", "darwin/amd64"],
        "limits": {"in_flight": 1},
        "host_permissions": {
            "views": ["modules", "generations"],
            "capabilities": [
                "cbpack.child-read.v1",
                "cbpack.child-write.v1",
                "cbpack.non-replayable.v1",
                "cbpack.sibling-other-write.v1"
            ]
        },
        "provides": [
            cap_entry("cbpack.parent.v1", "repeatable_read", &any_in_dig, json!([])),
            cap_entry("cbpack.child-read.v1", "repeatable_read", &any_in_dig, json!([])),
            cap_entry("cbpack.forbidden.v1", "repeatable_read", &any_in_dig, json!([])),
            cap_entry("cbpack.non-replayable.v1", "non_replayable", &any_in_dig, json!([])),
            cap_entry("cbpack.cursor-probe.v1", "repeatable_read", &any_in_dig, json!([])),
            cap_entry(
                "cbpack.parent-write.v1",
                "idempotent_write",
                &target_in_dig,
                json!([{"kind": "resource", "mode": "exclusive_write", "names": "target", "pointer": "/target", "context_scoped": true}])
            ),
            cap_entry(
                "cbpack.child-write.v1",
                "idempotent_write",
                &target_in_dig,
                json!([{"kind": "resource", "mode": "exclusive_write", "names": "target", "pointer": "/target", "context_scoped": true}])
            ),
            cap_entry(
                "cbpack.sibling-other-write.v1",
                "idempotent_write",
                &other_in_dig,
                json!([{"kind": "resource", "mode": "exclusive_write", "names": "other", "pointer": "/other", "context_scoped": true}])
            ),
        ],
        "requires": [],
        "optional": [],
        "secrets": [],
        "network": [],
        "devices": [],
        "permissions": []
    });
    let m_str = serde_json::to_string_pretty(&manifest).expect("manifest json");
    let digest = sw_digest::digest::<sw_digest::Bundle>(&m_str)
        .expect("digest")
        .to_string();
    let s_str = serde_json::to_string_pretty(&schemas).expect("schemas json");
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
    let exe_path = dir.join("cb-bin");
    std::fs::write(&exe_path, exe_bytes).expect("exe");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        dir.join(installed::INSTALL),
        json!({
            "executable": "cb-bin",
            "executable_sha256": exe_sha,
            "trust": "trusted"
        })
        .to_string(),
    )
    .expect("install.json");
    installed::read(dir).expect("read installed")
}

async fn submit_and_settle(
    daemon: &sw_core::Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> sw_core::OperationRead {
    submit_and_settle_as(
        daemon,
        Principal::Person("example@mac".into()),
        key,
        capability,
        arguments,
        context,
    )
    .await
}

async fn submit_and_settle_as(
    daemon: &sw_core::Daemon,
    principal: Principal,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> sw_core::OperationRead {
    let mut changes = daemon.feed().changes();
    let intent = Intent {
        principal,
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(capability).expect("cap"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: context.clone(),
    };
    let op: OperationId = match daemon.submit(intent).await.expect("submit") {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("unexpected submit: {other:?}"),
    };
    loop {
        changes.borrow_and_update();
        if let Some(read) = daemon.operation(op).await.expect("operation")
            && read.record.settled()
        {
            return read;
        }
        changes.changed().await.expect("feed open");
    }
}

async fn start_test_daemon(
    root: &Path,
) -> (
    Started,
    sw_extensions::Extensions,
    std::path::PathBuf,
    std::path::PathBuf,
    tokio::net::UnixListener,
) {
    let bundles_dir = root.join("bundles");
    let state_dir = root.join("state");
    let work_dir = state_dir.join("work");
    let config_dir = root.join("config");
    let sock_dir = root.join("sock");
    for d in [&bundles_dir, &state_dir, &work_dir, &config_dir, &sock_dir] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    let daemon_socket = sock_dir.join("forged.sock");
    let listener = tokio::net::UnixListener::bind(&daemon_socket).expect("bind dummy daemon sock");

    let (m_str, s_str, digest) = build_cb_bundle();
    let exe = script_bytes(&digest);
    let manifest_digest: sw_digest::Digest<sw_digest::Bundle> =
        digest.parse().expect("manifest digest");
    let gen_digest =
        installed::generation(&manifest_digest, &sha256_hex(&exe)).expect("generation digest");
    let hex = installed::digest_dir_name(&gen_digest);
    let _ = write_bundle_dir(
        &bundles_dir.join(CB_BUNDLE).join(&hex),
        &m_str,
        &s_str,
        &exe,
    );

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let reading = clock.clone();
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    let ext = sw_extensions::register(
        &mut composer,
        Settings {
            installed: bundles_dir,
            compiled: Vec::new(),
            work: work_dir,
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(|group| {
                if group <= 1 {
                    return;
                }
                let _ = std::process::Command::new("kill")
                    .args(["-KILL", "--", &format!("-{group}")])
                    .status();
            }),
            brokering: None,
            confine: Confine {
                state: state_dir.clone(),
                socket: daemon_socket.clone(),
                config: config_dir,
                runtime: None,
                sockets: Vec::new(),
            },
            providers: sw_extensions::Providers::default(),
            ceilings: Default::default(),
            claim_types: None,
        },
    )
    .expect("register")
    .expect("extensions");

    let composition = composer.compose(1).expect("compose");
    let store_path = state_dir.join("swd.db");
    let started = driver::open(
        &composition,
        Open {
            path: &store_path,
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "w3-b-test").expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::from_system()),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open daemon");

    (started, ext, daemon_socket, store_path, listener)
}

// --- Test 1 & 2 ------------------------------------------------------------------------

async fn test_in_flight_one_host_callbacks_permissions_dedup_and_leaf_lease() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (started, _ext, daemon_socket, _store_path, _listener) =
        start_test_daemon(dir.path()).await;
    let daemon = &started.daemon;
    let personal: ContextId = "personal".parse().expect("personal context");

    // Start the bundle in Context "personal".
    let start_op = submit_and_settle_as(
        daemon,
        Principal::Daemon(daemon.info().id),
        "start-cb-personal",
        sw_kernel::bundle::START,
        json!({"bundle": CB_BUNDLE}),
        personal.clone(),
    )
    .await;
    assert_eq!(
        start_op.record.state.as_str(),
        "succeeded",
        "{:?}",
        start_op.record.result
    );

    // Invoke parent capability on limits.in_flight=1 bundle inside bwrap.
    let parent_op = submit_and_settle(
        daemon,
        "parent-cb-1",
        "cbpack.parent.v1",
        json!({"daemon_socket": daemon_socket.display().to_string()}),
        personal.clone(),
    )
    .await;
    assert_eq!(
        parent_op.record.state.as_str(),
        "succeeded",
        "{:?}",
        parent_op.record.result
    );
    let out = &parent_op.record.result.as_ref().expect("result").output;

    assert_eq!(
        out["socket_blocked"],
        json!(true),
        "forged socket must be masked inside bwrap"
    );
    assert!(
        out["modules_rows"].as_u64().unwrap_or(0) >= 1,
        "host.view modules returned rows"
    );
    assert_eq!(out["denied_view"], json!("SW_HOST_PERMISSION_DENIED"));
    assert_eq!(out["forged_token"], json!("SW_HOST_PERMISSION_DENIED"));
    assert_eq!(out["missing_token"], json!("SW_HOST_PERMISSION_DENIED"));
    assert_eq!(out["spoofed_ctx"], json!("SW_HOST_PERMISSION_DENIED"));
    assert_eq!(out["denied_cap"], json!("SW_HOST_PERMISSION_DENIED"));

    // Sibling host.invoke under limits.in_flight=1 succeeded without deadlock.
    assert_eq!(out["sibling"]["state"], json!("succeeded"));
    assert_eq!(out["sibling"]["existing"], json!(false));
    assert_eq!(out["sibling"]["output"]["echo"], json!("from-parent"));

    // NonReplayable lost-reply deduplication under (parent_op, call_key).
    assert_eq!(out["nr_first"]["state"], json!("succeeded"));
    assert_eq!(out["nr_first"]["existing"], json!(false));
    assert_eq!(out["nr_retry"]["state"], json!("succeeded"));
    assert_eq!(out["nr_retry"]["existing"], json!(true));
    assert_eq!(
        out["nr_first"]["operation"], out["nr_retry"]["operation"],
        "(parent_op, call_key) must return identical Operation ID"
    );
    assert_eq!(
        out["nr_exec_count"],
        json!(1),
        "NonReplayable child must execute strictly once across retry"
    );

    // Leaf write-Lease rule + unfenced ancestor Lease borrowing across host.invoke.
    let write_op = submit_and_settle(
        daemon,
        "parent-write-1",
        "cbpack.parent-write.v1",
        json!({"target": "box-1"}),
        personal.clone(),
    )
    .await;
    assert_eq!(
        write_op.record.state.as_str(),
        "succeeded",
        "{:?}",
        write_op.record.result
    );
    let wout = &write_op.record.result.as_ref().expect("result").output;
    assert_eq!(wout["read_ok"]["state"], json!("succeeded"));
    assert_eq!(wout["borrow_ok"]["state"], json!("succeeded"));
    assert_eq!(wout["borrow_ok"]["output"]["target"], json!("box-1"));
    assert_eq!(wout["other_denied"], json!("SW_HOST_PERMISSION_DENIED"));
    assert_eq!(wout["unleased_denied"], json!("SW_HOST_PERMISSION_DENIED"));

    // Verify the borrowing child recorded parent_write's Lease in borrowed_leases (journal check).
    let child_op_id: OperationId = wout["borrow_ok"]["operation"]
        .as_str()
        .expect("child op id")
        .parse()
        .expect("parse op id");
    let child_read = daemon
        .operation(child_op_id)
        .await
        .expect("op")
        .expect("exists");
    assert_eq!(child_read.record.parent, Some(write_op.record.id));
    let accepted_borrowed = child_read.journal.iter().find_map(|e| match &e.body {
        sw_kernel::Body::Accepted(a) => Some(a.borrowed_leases.clone()),
        _ => None,
    });
    assert!(
        accepted_borrowed.as_ref().is_some_and(|b| b.len() == 1),
        "borrowing child must record ancestor lease in Accepted.borrowed_leases: {accepted_borrowed:?}"
    );

    started.daemon.stop();
    let _ = started.thread.join();
}

// --- Test 3 ----------------------------------------------------------------------------

async fn test_context_isolation_and_durable_cursors_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (started, ext, _sock, _store_path, _listener) = start_test_daemon(dir.path()).await;
    let daemon = &started.daemon;
    let personal: ContextId = "personal".parse().expect("personal context");
    let acme: ContextId = "acme".parse().expect("acme context");

    // Start bundle in "personal".
    let s1 = submit_and_settle_as(
        daemon,
        Principal::Daemon(daemon.info().id),
        "start-personal",
        sw_kernel::bundle::START,
        json!({"bundle": CB_BUNDLE}),
        personal.clone(),
    )
    .await;
    assert_eq!(s1.record.state.as_str(), "succeeded");

    // Write & test monotonic cursor in "personal" (10 -> regress 9 refused -> 42).
    let p_write = submit_and_settle(
        daemon,
        "cursor-personal-write",
        "cbpack.cursor-probe.v1",
        json!({
            "mode": "write_and_check",
            "stream": "events",
            "seq1": 10,
            "cursor1": "dmn:1:10",
            "test_regress": true,
            "seq2": 42,
            "cursor2": "dmn:1:42"
        }),
        personal.clone(),
    )
    .await;
    assert_eq!(
        p_write.record.state.as_str(),
        "succeeded",
        "{:?}",
        p_write.record.result
    );
    let pout = &p_write.record.result.as_ref().expect("res").output;
    let boot_personal_1 = pout["boot_dir"].as_str().expect("boot_dir").to_owned();
    assert_eq!(pout["before"]["seq"], json!(0));
    assert_eq!(pout["before"]["context"], json!("personal"));
    assert_eq!(pout["ack1"]["seq"], json!(10));
    assert_eq!(pout["regress_err"], json!("SW_ARGUMENTS_INVALID"));
    assert_eq!(pout["ack2"]["seq"], json!(42));
    // Verify 0 cursor/state files were written in private dir (only pinned executable `cb-bin`).
    assert_eq!(
        pout["private_files"],
        json!(["cb-bin"]),
        "bundle must write 0 local files in its private directory"
    );

    // Invoke in "acme" Context (auto-spawns isolated process for Context "acme").
    let v_write = submit_and_settle(
        daemon,
        "cursor-acme-write",
        "cbpack.cursor-probe.v1",
        json!({
            "mode": "write_and_check",
            "stream": "events",
            "seq1": 7,
            "cursor1": "dmn:1:7",
            "test_regress": false
        }),
        acme.clone(),
    )
    .await;
    assert_eq!(
        v_write.record.state.as_str(),
        "succeeded",
        "{:?}",
        v_write.record.result
    );
    let vout = &v_write.record.result.as_ref().expect("res").output;
    let boot_acme_1 = vout["boot_dir"].as_str().expect("boot_dir").to_owned();
    assert_ne!(
        boot_personal_1, boot_acme_1,
        "personal and acme must run in separate Context-isolated processes"
    );
    assert_eq!(
        vout["before"]["seq"],
        json!(0),
        "acme cursor starts at 0 independent of personal"
    );
    assert_eq!(vout["before"]["context"], json!("acme"));
    assert_eq!(vout["ack1"]["seq"], json!(7));
    assert_eq!(vout["private_files"], json!(["cb-bin"]));
    let visible_in_acme: Vec<&str> = vout["visible_op_ids"]
        .as_array()
        .expect("visible_op_ids")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let personal_op_str = p_write.record.id.to_string();
    assert!(
        !visible_in_acme.contains(&personal_op_str.as_str()),
        "host.view generations in acme must never leak personal operations: {visible_in_acme:?}"
    );
    let keys: Vec<ProcessKey> = ext.modules().process_keys();
    assert_eq!(
        keys.len(),
        2,
        "expected 2 isolated Context processes: {keys:?}"
    );

    // Stop and restart each context's bundle -> stopping `personal` leaves `acme` untouched,
    // and stopping `acme` too gives both fresh PIDs while cursors persist durably in swd!
    let stop_personal = submit_and_settle_as(
        daemon,
        Principal::Daemon(daemon.info().id),
        "stop-cb-personal",
        sw_kernel::bundle::STOP,
        json!({"bundle": CB_BUNDLE}),
        personal.clone(),
    )
    .await;
    assert_eq!(stop_personal.record.state.as_str(), "succeeded");
    assert_eq!(
        ext.modules().process_keys().len(),
        1,
        "stopping personal must leave acme's process running"
    );
    let stop_acme = submit_and_settle_as(
        daemon,
        Principal::Daemon(daemon.info().id),
        "stop-cb-acme",
        sw_kernel::bundle::STOP,
        json!({"bundle": CB_BUNDLE}),
        acme.clone(),
    )
    .await;
    assert_eq!(stop_acme.record.state.as_str(), "succeeded");
    let restart_op = submit_and_settle_as(
        daemon,
        Principal::Daemon(daemon.info().id),
        "restart-cb-personal",
        sw_kernel::bundle::START,
        json!({"bundle": CB_BUNDLE}),
        personal.clone(),
    )
    .await;
    assert_eq!(restart_op.record.state.as_str(), "succeeded");

    let p_after = submit_and_settle(
        daemon,
        "cursor-personal-after-restart",
        "cbpack.cursor-probe.v1",
        json!({"mode": "read", "stream": "events"}),
        personal.clone(),
    )
    .await;
    assert_eq!(p_after.record.state.as_str(), "succeeded");
    let pa_out = &p_after.record.result.as_ref().expect("res").output;
    assert_ne!(
        pa_out["boot_dir"].as_str(),
        Some(boot_personal_1.as_str()),
        "restarted bundle must run in a fresh process"
    );
    assert_eq!(pa_out["current"]["seq"], json!(42));
    assert_eq!(pa_out["current"]["cursor"], json!("dmn:1:42"));
    assert_eq!(pa_out["private_files"], json!(["cb-bin"]));

    let v_after = submit_and_settle(
        daemon,
        "cursor-acme-after-restart",
        "cbpack.cursor-probe.v1",
        json!({"mode": "read", "stream": "events"}),
        acme.clone(),
    )
    .await;
    assert_eq!(v_after.record.state.as_str(), "succeeded");
    let va_out = &v_after.record.result.as_ref().expect("res").output;
    assert_ne!(va_out["boot_dir"].as_str(), Some(boot_acme_1.as_str()));
    assert_eq!(va_out["current"]["seq"], json!(7));
    assert_eq!(va_out["current"]["cursor"], json!("dmn:1:7"));
    assert_eq!(va_out["private_files"], json!(["cb-bin"]));

    started.daemon.stop();
    let _ = started.thread.join();
}
