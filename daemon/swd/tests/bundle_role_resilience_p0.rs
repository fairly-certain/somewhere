//! Phase 0 red tests for `bundle-role-call-resilience-plan.md` (I1, I2/I6, I4, I5, I7).
//!
//! Each ignored test pins a defect confirmed in Phase 0 and is un-ignored by its owning phase:
//!   cargo test -p swd --test bundle_role_resilience_p0 -- --ignored
//!
//! Test 3 (I3: expired RepeatableRead vs IdempotentWrite control) lives in
//! `core/driver/tests/core/bundle_resilience_p0.rs`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: installs synthetic ticket bundles under tempdir for Phase 0 red gates"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{Clock, SystemClock};
use sw_core::driver::{self, Open, Started};
use sw_core::{Composer, Daemon, DriverConfig};
use sw_extensions::confine::Confine;
use sw_extensions::{Extensions, RuntimeConfig, Settings, installed};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, ContextId, Intent, IntentKey, KernelConfig, OperationId, OperationState,
    Principal, RngIds, Submitted, Terminal, ViewRequest, bundle,
};
use swd::tickets::{self, TicketSettings};

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn kill_group(pid: u32) {
    let _ = Command::new("kill")
        .args(["-9", &format!("-{pid}")])
        .status();
}

fn allow_all_policy() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"bundle-role-resilience-p0"}"#)
            .expect("digest"),
    }
}

fn ticket_pack_manifest(bundle_id: &str, kind: &str, context_isolated: bool) -> (String, String) {
    let config_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "properties": {}
    });
    let config_digest = sw_digest::digest::<sw_digest::Schema>(&config_schema.to_string())
        .expect("config schema digest")
        .to_string();
    let schemas_text =
        serde_json::to_string_pretty(&json!({ &config_digest: config_schema })).expect("schemas");
    let mut manifest = json!({
        "bundle": bundle_id,
        "publisher": "p0-test",
        "version": "0.1.0",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "configuration": config_digest,
        "config_schema": config_schema,
        "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
        "limits": {"in_flight": 4},
        "devices": [],
        "network": [],
        "optional": [],
        "permissions": [],
        "requires": [],
        "secrets": [],
        "required_host_features": ["multi_role"],
        "ticket_role": {
            "class": "evidence_only",
            "kind": kind,
            "verbs": ["read", "resolve"]
        },
        "provides": []
    });
    if context_isolated {
        manifest["isolation"] = json!("per_context");
    }
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("manifest");
    (manifest_text, schemas_text)
}

fn ticket_pack_script(bundle_id: &str, kind: &str, manifest_digest: &str, hang: bool) -> Vec<u8> {
    let hang_py = if hang { "True" } else { "False" };
    format!(
        r#"#!/usr/bin/env python3
import json, sys, time
BUNDLE_DIGEST = "{manifest_digest}"
HANG = {hang_py}
def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()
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
        send({{"jsonrpc":"2.0","id":req_id,"result":{{"protocol":2,"bundle":BUNDLE_DIGEST,"capabilities":[],"ticket_role":{{"kind":"{kind}","verbs":["read","resolve"]}}}}}})
    elif method == "probe":
        send({{"jsonrpc":"2.0","id":req_id,"result":{{"ready":True,"bundle":"{bundle_id}","version":"0.1.0"}}}})
    elif method in ("ticket.resolve", "tickets.resolve"):
        if HANG:
            time.sleep(60)
            continue
        raw = str(params.get("key_or_url") or params.get("key") or "").strip().upper()
        if ":" in raw:
            raw = raw.split(":", 1)[1]
        send({{"jsonrpc":"2.0","id":req_id,"result":{{"ticket":{{"source":"{kind}","id":raw,"canonical_key":"{kind}:" + raw,"web_url":"https://tracker.invalid/" + raw}}}}}})
    elif method in ("ticket.read", "tickets.read"):
        if HANG:
            time.sleep(60)
            continue
        tid = str(params.get("ticket_id") or params.get("id") or "").strip().upper()
        send({{"jsonrpc":"2.0","id":req_id,"result":{{"ticket":{{"source":"{kind}","id":tid,"canonical_key":"{kind}:" + tid,"title":"Title for " + tid,"state":"Open","revision":"1","web_url":"https://tracker.invalid/" + tid}}}}}})
    else:
        send({{"jsonrpc":"2.0","id":req_id,"error":{{"code":-32601,"message":"unknown " + method}}}})
"#
    )
    .into_bytes()
}

fn stage_bundle(
    bundles_dir: &Path,
    bundle_id: &str,
    manifest_text: &str,
    schemas_text: &str,
    exe_bytes: &[u8],
) -> std::path::PathBuf {
    let manifest_digest =
        sw_digest::digest::<sw_digest::Bundle>(manifest_text).expect("manifest digest");
    let exe_sha = sha256_hex(exe_bytes);
    let gen_digest = installed::generation(&manifest_digest, &exe_sha).expect("generation");
    let hex = installed::digest_dir_name(&gen_digest);
    let gen_dir = bundles_dir.join(bundle_id).join(&hex);
    std::fs::create_dir_all(&gen_dir).expect("mkdir gen");
    std::fs::write(gen_dir.join(installed::MANIFEST), manifest_text).expect("manifest");
    std::fs::write(gen_dir.join(installed::SCHEMAS), schemas_text).expect("schemas");
    let exe_path = gen_dir.join(bundle_id);
    std::fs::write(&exe_path, exe_bytes).expect("exe");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        gen_dir.join(installed::INSTALL),
        json!({"executable": bundle_id, "executable_sha256": exe_sha, "trust": "trusted"})
            .to_string(),
    )
    .expect("install.json");
    std::fs::write(bundles_dir.join(bundle_id).join(installed::CURRENT), &hex).expect(".current");
    exe_path
}

fn open_p0_daemon(
    root: &Path,
    bundles_dir: &Path,
    follow_tickets: bool,
) -> (Started, Extensions, tokio::net::UnixListener) {
    let state_dir = root.join("state");
    let work_dir = state_dir.join("work");
    let config_dir = root.join("config");
    let sock_dir = root.join("sock");
    for d in [&state_dir, &work_dir, &config_dir, &sock_dir] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    let sock = sock_dir.join("sw-api.sock");
    let _ = std::fs::remove_file(&sock);
    let listener = tokio::net::UnixListener::bind(&sock).expect("bind sock");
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
            confine: Confine {
                state: state_dir.clone(),
                socket: sock,
                config: config_dir,
                runtime: std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from),
                sockets: Vec::new(),
            },
            providers: Default::default(),
            ceilings: Default::default(),
            claim_types: None,
        },
        RuntimeConfig::default(),
    )
    .expect("register extensions")
    .expect("extensions active");
    let claim_types = sw_claims::ClaimTypeRegistry::new();
    claim_types
        .register_type(sw_claims::ClaimType {
            name: "implements".into(),
            version: 1,
            subject_kind: "resource".into(),
            object: sw_claims::ObjectKind::Reference { source: None },
            cardinality: sw_claims::Cardinality::Many,
            role: sw_claims::Role::About,
            derived: false,
            corroborates: None,
            stale: sw_claims::StaleRule::Never,
            display: sw_claims::DisplayHint::default(),
            arguments_schema: None,
        })
        .expect("register implements claim type");
    let snapshots = tickets::register_with_roles(
        &mut composer,
        follow_tickets,
        TicketSettings::default(),
        Some(ext.roles().clone()),
    )
    .expect("register tickets");
    sw_family_claims::register(&mut composer, claim_types, snapshots).expect("register claims");
    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &state_dir.join("swd.db"),
            policy: allow_all_policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "p0-swd").expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::from_system()),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");
    (started, ext, listener)
}

async fn run_intent(
    daemon: &Daemon,
    key: &str,
    cap: &str,
    args: Value,
    ctx: ContextId,
) -> sw_kernel::Operation {
    let op_id: OperationId = match daemon
        .submit(Intent {
            principal: "p0@host".parse::<Principal>().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context: ctx,
        })
        .await
        .expect("submit")
    {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("expected accepted, got {other:?}"),
    };
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        if let Some(read) = daemon.operation(op_id).await.expect("read op")
            && read.record.settled()
        {
            return read.record;
        }
        if changes.changed().await.is_err() {
            panic!("feed closed before {op_id} settled");
        }
    }
}

/// Phase 0 / Test 1 (I1): A bundle whose start failed with `SW_EXTENSION_DIGEST` must cause
/// `tickets.resolve.v1` to return within 2 s naming `SW_EXTENSION_DIGEST`, never hanging 15 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p0_i1_failed_start_digest_mismatch_fails_fast_within_two_seconds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (manifest_text, schemas_text) = ticket_pack_manifest("p0-ticket", "youtrack", false);
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let good_exe = ticket_pack_script("p0-ticket", "youtrack", &manifest_digest.to_string(), false);
    let exe_path = stage_bundle(
        &bundles_dir,
        "p0-ticket",
        &manifest_text,
        &schemas_text,
        &good_exe,
    );
    // Tamper the installed executable after install.json pinned the original hash.
    std::fs::write(&exe_path, b"#!/bin/sh\necho tampered\n").expect("tamper");

    let (started, _ext, _sock) = open_p0_daemon(dir.path(), &bundles_dir, false);
    let start_op = run_intent(
        &started.daemon,
        "start-tampered",
        bundle::START,
        json!({"bundle": "p0-ticket"}),
        ContextId::default(),
    )
    .await;
    assert!(matches!(
        start_op.state,
        OperationState::Settled(Terminal::Failed(_))
    ));

    // Must answer within 2 s (not hang 15 s * 6 attempts) and carry SW_EXTENSION_DIGEST.
    let began = SystemClock.now();
    let resolve_op = run_intent(
        &started.daemon,
        "resolve-tampered",
        "tickets.resolve.v1",
        json!({"input": "youtrack:INT-9722"}),
        ContextId::default(),
    )
    .await;
    let elapsed = SystemClock.now().duration_since(began);
    assert!(
        elapsed <= SignedDuration::from_secs(2),
        "I1: expected <2 s fast refusal, took {elapsed:?}"
    );
    let payload = serde_json::to_string(&resolve_op.result).expect("json");
    assert!(
        payload.contains("SW_EXTENSION_DIGEST"),
        "I1: expected SW_EXTENSION_DIGEST in result, got {payload}"
    );
    started.daemon.stop();
    let _ = started.thread.join();
}

/// Phase 1 (I1 / P1): An idle ticket bundle wakes automatically on first role call, answers
/// all 8 concurrent callers with the live title, and submits exactly one start Operation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p1_idle_ticket_role_wakes_once_under_concurrent_callers_and_answers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (manifest_text, schemas_text) = ticket_pack_manifest("p1-wake", "youtrack", false);
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let exe = ticket_pack_script("p1-wake", "youtrack", &manifest_digest.to_string(), false);
    stage_bundle(&bundles_dir, "p1-wake", &manifest_text, &schemas_text, &exe);

    let (started, _ext, _sock) = open_p0_daemon(dir.path(), &bundles_dir, false);
    // Bundle is installed and idle (never started yet). Fire 64 concurrent resolves,
    // cancelling half while in flight to verify waiter cleanup and single-owner wake (P1/P2).
    let mut active = tokio::task::JoinSet::new();
    let mut cancelled = Vec::new();
    for i in 0..64 {
        let daemon = started.daemon.clone();
        if i % 2 == 0 {
            active.spawn(async move {
                run_intent(
                    &daemon,
                    &format!("wake-burst-{i}"),
                    "tickets.resolve.v1",
                    json!({"input": format!("youtrack:INT-{}", 9800 + i)}),
                    ContextId::default(),
                )
                .await
            });
        } else {
            cancelled.push(tokio::spawn(async move {
                run_intent(
                    &daemon,
                    &format!("wake-cancel-{i}"),
                    "tickets.resolve.v1",
                    json!({"input": format!("youtrack:INT-{}", 9800 + i)}),
                    ContextId::default(),
                )
                .await
            }));
        }
    }
    for handle in cancelled {
        handle.abort();
    }
    let mut resolved = 0usize;
    while let Some(res) = active.join_next().await {
        let op = res.expect("task");
        assert!(
            matches!(op.state, OperationState::Settled(Terminal::Succeeded)),
            "concurrent wake resolve failed: {:?}",
            op.state
        );
        let out = &op.result.as_ref().expect("result").output;
        assert!(
            out.get("title")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("Title for INT-")),
            "expected live title after wake, got {out:?}"
        );
        resolved += 1;
    }
    assert_eq!(resolved, 32);

    // Single-owner wake (P1): `modules` View records generation == 1 (exactly one start).
    let page = started
        .daemon
        .view(ViewRequest {
            view: bundle::VIEW.into(),
            ..ViewRequest::default()
        })
        .await
        .expect("modules view");
    let row = page
        .rows
        .iter()
        .find(|r| r["bundle"] == "p1-wake")
        .expect("p1-wake in modules view");
    assert_eq!(row["state"], json!("ready"));
    assert_eq!(
        row["generation"],
        json!(1),
        "P1: 8 concurrent callers must trigger exactly one module start, got row={row:?}"
    );
    started.daemon.stop();
    let _ = started.thread.join();
}

/// Phase 1 (I1): An explicitly stopped role bundle refuses immediately without auto-waking.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p1_explicitly_stopped_role_refuses_immediately_without_auto_wake() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (manifest_text, schemas_text) = ticket_pack_manifest("p1-stop", "youtrack", false);
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let exe = ticket_pack_script("p1-stop", "youtrack", &manifest_digest.to_string(), false);
    stage_bundle(&bundles_dir, "p1-stop", &manifest_text, &schemas_text, &exe);

    let (started, _ext, _sock) = open_p0_daemon(dir.path(), &bundles_dir, false);
    let start_op = run_intent(
        &started.daemon,
        "start-before-stop",
        bundle::START,
        json!({"bundle": "p1-stop"}),
        ContextId::default(),
    )
    .await;
    assert!(matches!(
        start_op.state,
        OperationState::Settled(Terminal::Succeeded)
    ));
    let stop_op = run_intent(
        &started.daemon,
        "explicit-stop",
        bundle::STOP,
        json!({"bundle": "p1-stop"}),
        ContextId::default(),
    )
    .await;
    assert!(matches!(
        stop_op.state,
        OperationState::Settled(Terminal::Succeeded)
    ));

    let began = SystemClock.now();
    let resolve_op = run_intent(
        &started.daemon,
        "resolve-stopped",
        "tickets.resolve.v1",
        json!({"input": "youtrack:INT-9722"}),
        ContextId::default(),
    )
    .await;
    let elapsed = SystemClock.now().duration_since(began);
    assert!(
        elapsed <= SignedDuration::from_secs(2),
        "stopped role must refuse immediately, took {elapsed:?}"
    );
    let warn = resolve_op
        .result
        .as_ref()
        .and_then(|r| r.output.get("lookup_warning"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        warn.contains("stopped"),
        "expected stopped refusal in lookup_warning, got {warn:?}"
    );
    started.daemon.stop();
    let _ = started.thread.join();
}

/// Phase 0 / Test 2 (I2/I6): A hung ticket role must degrade within `tickets.resolve.v1`'s
/// 15 s budget, returning a normalised reference, `coverage = unavailable`, and `lookup_warning`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "bundle-role-resilience P0: un-ignore in Phase 5 (I2/I6)"]
async fn p0_i2_i6_hung_ticket_role_degrades_within_budget_with_unavailable_coverage() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (manifest_text, schemas_text) = ticket_pack_manifest("p0-hung", "youtrack", false);
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let hung_exe = ticket_pack_script("p0-hung", "youtrack", &manifest_digest.to_string(), true);
    stage_bundle(
        &bundles_dir,
        "p0-hung",
        &manifest_text,
        &schemas_text,
        &hung_exe,
    );

    let (started, _ext, _sock) = open_p0_daemon(dir.path(), &bundles_dir, false);
    let start_op = run_intent(
        &started.daemon,
        "start-hung",
        bundle::START,
        json!({"bundle": "p0-hung"}),
        ContextId::default(),
    )
    .await;
    assert!(
        matches!(start_op.state, OperationState::Settled(Terminal::Succeeded)),
        "fixture bundle must start cleanly: state={:?} result={:?}",
        start_op.state,
        start_op.result
    );

    let began = SystemClock.now();
    let resolve_op = run_intent(
        &started.daemon,
        "resolve-hung",
        "tickets.resolve.v1",
        json!({"input": "youtrack:INT-9722"}),
        ContextId::default(),
    )
    .await;
    let elapsed = SystemClock.now().duration_since(began);
    assert!(
        elapsed <= SignedDuration::from_secs(14),
        "I2/I6: expected degradation within 15 s budget, took {elapsed:?}"
    );
    assert_eq!(resolve_op.restarts.get(), 0, "I2/I6: no restarts expected");
    assert!(
        matches!(
            resolve_op.state,
            OperationState::Settled(Terminal::Succeeded)
        ),
        "I6: hung tracker must degrade cleanly, got {:?}",
        resolve_op.state
    );
    let output = &resolve_op.result.as_ref().expect("result").output;
    assert_eq!(output["coverage"], json!("unavailable"));
    assert!(
        output
            .get("lookup_warning")
            .and_then(Value::as_str)
            .is_some(),
        "I6: expected lookup_warning in {output:?}"
    );
    started.daemon.stop();
    let _ = started.thread.join();
}

/// Phase 0 / Test 4 (I4): After a failed start whose old Generation digest is no longer offered
/// (reproducing the `m.last == None` drop at `core/kernel/src/bundle.rs:685`), `modules` View
/// must still expose a `failed` row naming the bundle and reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "bundle-role-resilience P0: un-ignore in Phase 4 (I4)"]
async fn p0_i4_failed_module_remains_visible_in_modules_view_after_digest_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (manifest_text, schemas_text) = ticket_pack_manifest("p0-vis", "youtrack", false);
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let exe_v1 = ticket_pack_script("p0-vis", "youtrack", &manifest_digest.to_string(), false);
    let exe_v1_sha = sha256_hex(&exe_v1);
    let gen_v1 = installed::generation(&manifest_digest, &exe_v1_sha).expect("gen v1");
    let exe_path = stage_bundle(
        &bundles_dir,
        "p0-vis",
        &manifest_text,
        &schemas_text,
        &exe_v1,
    );
    std::fs::write(&exe_path, b"#!/bin/sh\necho mismatch\n").expect("tamper");

    let (started, _ext, _sock) = open_p0_daemon(dir.path(), &bundles_dir, false);
    let _ = run_intent(
        &started.daemon,
        "start-fail-v1",
        bundle::START,
        json!({"bundle": "p0-vis", "digest": gen_v1.to_string()}),
        ContextId::default(),
    )
    .await;
    started.daemon.stop();
    let _ = started.thread.join();

    // Replace the on-disk bundle with a new Generation so the earlier logged digest is no longer
    // offered on reopen — triggering the historical `m.last == None` row drop.
    std::fs::remove_dir_all(&bundles_dir).expect("clear old gen");
    let mut exe_v2 = exe_v1;
    exe_v2.extend_from_slice(b"\n# v2\n");
    stage_bundle(
        &bundles_dir,
        "p0-vis",
        &manifest_text,
        &schemas_text,
        &exe_v2,
    );

    let (reopened, _ext2, _sock2) = open_p0_daemon(dir.path(), &bundles_dir, false);
    let page = reopened
        .daemon
        .view(ViewRequest {
            view: bundle::VIEW.into(),
            ..ViewRequest::default()
        })
        .await
        .expect("modules view");
    assert!(
        page.rows.iter().any(|r| r["bundle"] == "p0-vis"),
        "I4: failed bundle vanished from modules View after reopen: {:?}",
        page.rows
    );
    reopened.daemon.stop();
    let _ = reopened.thread.join();
}

/// Phase 0 / Test 5 (I5): After a bundle fails start with `SW_EXTENSION_DIGEST`, restoring the
/// valid original bytes (same Generation digest) must allow `restore()` on reopen to bring the
/// module back to `ready` with no manual start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "bundle-role-resilience P0: un-ignore in Phase 4 (I5)"]
async fn p0_i5_same_digest_repair_self_heals_on_restore() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (manifest_text, schemas_text) = ticket_pack_manifest("p0-heal", "youtrack", false);
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let good_exe = ticket_pack_script("p0-heal", "youtrack", &manifest_digest.to_string(), false);
    let exe_path = stage_bundle(
        &bundles_dir,
        "p0-heal",
        &manifest_text,
        &schemas_text,
        &good_exe,
    );
    std::fs::write(&exe_path, b"#!/bin/sh\necho bad\n").expect("tamper");

    let (started, _ext, _sock) = open_p0_daemon(dir.path(), &bundles_dir, false);
    let failed_op = run_intent(
        &started.daemon,
        "start-fail-heal",
        bundle::START,
        json!({"bundle": "p0-heal"}),
        ContextId::default(),
    )
    .await;
    assert!(matches!(
        failed_op.state,
        OperationState::Settled(Terminal::Failed(_))
    ));
    started.daemon.stop();
    let _ = started.thread.join();

    // Reinstall the exact valid bytes (same Generation digest).
    std::fs::write(&exe_path, &good_exe).expect("restore valid exe");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let (reopened, ext2, _sock2) = open_p0_daemon(dir.path(), &bundles_dir, false);
    let scheduled = ext2.restore(&reopened.daemon).await;
    assert!(
        scheduled.iter().any(|(id, _)| id == "p0-heal"),
        "I5: restore() must re-attempt failed bundle after same-digest repair (scheduled={scheduled:?})"
    );
    reopened.daemon.stop();
    let _ = reopened.thread.join();
}

/// Phase 0 / Test 6 (I7): `tickets.snapshots.observe.v1` must refresh referenced tickets across
/// non-default Contexts rather than only `ContextId::default()`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "bundle-role-resilience P0: un-ignore in Phase 5 (I7)"]
async fn p0_i7_ticket_snapshots_refresh_covers_non_default_contexts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (manifest_text, schemas_text) = ticket_pack_manifest("p0-snap", "youtrack", false);
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let exe = ticket_pack_script("p0-snap", "youtrack", &manifest_digest.to_string(), false);
    stage_bundle(&bundles_dir, "p0-snap", &manifest_text, &schemas_text, &exe);

    let (started, _ext, _sock) = open_p0_daemon(dir.path(), &bundles_dir, true);
    let start_op = run_intent(
        &started.daemon,
        "start-snap",
        bundle::START,
        json!({"bundle": "p0-snap"}),
        ContextId::default(),
    )
    .await;
    assert!(
        matches!(start_op.state, OperationState::Settled(Terminal::Succeeded)),
        "fixture bundle must start cleanly: state={:?} result={:?}",
        start_op.state,
        start_op.result
    );

    let ctx_b = ContextId::new("org-b").expect("ctx");
    let claim_op = run_intent(
        &started.daemon,
        "claim-org-b",
        "claims.assert.v1",
        json!({
            "subject": "res_demo",
            "type": "implements",
            "object": {"kind": "reference", "source": "youtrack", "id": "INT-9722"}
        }),
        ctx_b.clone(),
    )
    .await;
    assert!(
        matches!(claim_op.state, OperationState::Settled(Terminal::Succeeded)),
        "claim assert must succeed: state={:?} result={:?}",
        claim_op.state,
        claim_op.result
    );

    // Submit recurring snapshot observations in default Context AND org-b Context:
    // default Context's schedule MUST NOT touch org-b's claim (tenant isolation), while
    // org-b's own schedule refreshes org-b's claim.
    let default_obs_id = match started
        .daemon
        .submit(Intent {
            principal: "p0@host".parse::<Principal>().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new("observe-default").expect("key"),
            capability: CapabilityName::new("tickets.snapshots.observe.v1").expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit default observe")
    {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("expected accepted, got {other:?}"),
    };
    let org_b_obs_id = match started
        .daemon
        .submit(Intent {
            principal: "p0@host".parse::<Principal>().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new("observe-org-b").expect("key"),
            capability: CapabilityName::new("tickets.snapshots.observe.v1").expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: ctx_b.clone(),
        })
        .await
        .expect("submit org-b observe")
    {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("expected accepted, got {other:?}"),
    };
    let mut changes = started.daemon.feed().changes();
    let (default_op, org_b_op) = loop {
        changes.borrow_and_update();
        let d = started
            .daemon
            .operation(default_obs_id)
            .await
            .expect("read");
        let b = started.daemon.operation(org_b_obs_id).await.expect("read");
        if let (Some(d), Some(b)) = (d, b)
            && d.record.result.is_some()
            && b.record.result.is_some()
        {
            break (d.record, b.record);
        }
        if changes.changed().await.is_err() {
            panic!("feed closed before schedules recorded samples");
        }
    };
    let default_fetched = default_op
        .result
        .as_ref()
        .and_then(|r| r.output.get("fetched"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    assert_eq!(
        default_fetched, 0,
        "I7: default Context schedule must leave org-b's claim alone"
    );
    let org_b_fetched = org_b_op
        .result
        .as_ref()
        .and_then(|r| r.output.get("fetched"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    assert!(
        org_b_fetched >= 1,
        "I7: expected org-b's own schedule to refresh org-b's claim, got output={:?}",
        org_b_op.result.as_ref().map(|r| &r.output)
    );
    started.daemon.stop();
    let _ = started.thread.join();
}
