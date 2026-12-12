//! Phase 5 & Performance Gate P4 integration tests:
//! - Per-Context `TicketContextMap` isolation and bare-key degradation (`< 1 s`, `restarts == 0`).
//! - Per-link Generation provenance retention across v1 -> v2 hot-swap and `fetch = false` coverage.
//! - Dual-source versioned `ticket_role` routing, collision refusal, and per-source short-circuiting.
//! - Gate P4: 5 Contexts with >32 tickets, per-Context source buckets, round-robin fairness cursor,
//!   zero cross-Context `fixed_by` trigger fan-out, and orphaned schedule cleanup on Context removal.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: stages synthetic ticket bundles under tempdir and spawns local role subprocesses"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{Clock, SystemClock};
use sw_core::driver::{self, DriverConfig, Open, Started};
use sw_core::{Composer, Composition};
use sw_extensions::confine::Confine;
use sw_extensions::{Extensions, RuntimeConfig, Settings, installed};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, ContextId, Intent, IntentKey, KernelConfig, Operation, OperationState,
    Principal, RngIds, Submitted, Terminal, bundle,
};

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
        evaluator: sw_digest::digest(r#"{"evaluator":"ticket-resilience-p5"}"#).expect("digest"),
    }
}

fn manifest_with_matchers(
    bundle_id: &str,
    kind: &str,
    schemes: &[&str],
    key_prefixes: &[&str],
    context_isolated: bool,
) -> (String, String) {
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
    let mut ticket_role = json!({
        "class": "evidence_only",
        "kind": kind,
        "verbs": ["read", "resolve"]
    });
    if !schemes.is_empty() || !key_prefixes.is_empty() {
        let obj = ticket_role.as_object_mut().expect("object");
        obj.insert("matcher_version".into(), json!(1));
        if !schemes.is_empty() {
            obj.insert("schemes".into(), json!(schemes));
        }
        if !key_prefixes.is_empty() {
            obj.insert("key_prefixes".into(), json!(key_prefixes));
        }
    }
    let mut manifest = json!({
        "bundle": bundle_id,
        "publisher": "p5-test",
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
        "ticket_role": ticket_role,
        "provides": []
    });
    if context_isolated {
        manifest["host_permissions"] = json!({"views": ["claims"], "capabilities": []});
    }
    (
        serde_json::to_string_pretty(&manifest).expect("manifest"),
        schemas_text,
    )
}

fn ticket_script(
    bundle_id: &str,
    kind: &str,
    manifest_digest: &str,
    title_prefix: &str,
) -> Vec<u8> {
    format!(
        r#"#!/usr/bin/env python3
import json, sys

BUNDLE_DIGEST = "{manifest_digest}"

def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    if mid is None:
        continue
    method = msg.get("method", "")
    params = msg.get("params") or {{}}
    if method == "hello":
        send({{"jsonrpc":"2.0","id":mid,"result":{{"protocol":2,"bundle":BUNDLE_DIGEST,"capabilities":[],"ticket_role":{{"kind":"{kind}","verbs":["read","resolve"]}}}}}})
    elif method == "probe":
        send({{"jsonrpc":"2.0","id":mid,"result":{{"ready":True,"bundle":"{bundle_id}","version":"0.1.0"}}}})
    elif method in ("ticket.resolve", "tickets.resolve"):
        key = str(params.get("key_or_url") or params.get("key") or "").strip().upper()
        tid = key.split(":", 1)[1] if ":" in key else key
        send({{"jsonrpc":"2.0","id":mid,"result":{{"ticket":{{"source":"{kind}","id":tid,"canonical_key":"{kind}:" + tid}}}}}})
    elif method in ("ticket.read", "tickets.read"):
        tid = str(params.get("ticket_id") or params.get("id") or "").strip().upper()
        send({{"jsonrpc":"2.0","id":mid,"result":{{"ticket":{{"id":tid,"canonical_key":"{kind}:" + tid,"title":"{title_prefix} " + tid,"state":"open","revision":"1"}}}}}})
    else:
        send({{"jsonrpc":"2.0","id":mid,"error":{{"code":-32601,"message":"unknown method " + str(method)}}}})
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
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(manifest_text).expect("digest");
    let exe_sha = sha256_hex(exe_bytes);
    let generation = installed::generation(&manifest_digest, &exe_sha).expect("gen");
    let hex = installed::digest_dir_name(&generation);
    let gen_dir = bundles_dir.join(bundle_id).join(&hex);
    std::fs::create_dir_all(&gen_dir).expect("mkdir gen dir");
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

async fn run_intent(
    daemon: &sw_core::Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> Operation {
    let submitted = daemon
        .submit(Intent {
            principal: "p5@host".parse::<Principal>().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(capability).expect("cap"),
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context,
        })
        .await
        .expect("submit");
    let op_id = match submitted {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("unexpected submit outcome for {key}: {other:?}"),
    };
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        if let Some(op) = daemon.operation(op_id).await.expect("read op")
            && op.record.settled()
        {
            return op.record;
        }
        if changes.changed().await.is_err() {
            panic!("feed closed before {key} settled");
        }
    }
}

fn open_p5_daemon(
    root: &Path,
    bundles_dir: &Path,
    contexts: swd::tickets::TicketContextMap,
    follow_tickets: bool,
) -> (
    Started,
    Extensions,
    Composition,
    Arc<swd::tickets::TicketSnapshots>,
    tokio::net::UnixListener,
) {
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
    let snapshots = swd::tickets::register_for_contexts(
        &mut composer,
        follow_tickets,
        contexts,
        Some(ext.roles().clone()),
    )
    .expect("register tickets");
    sw_family_claims::register(&mut composer, claim_types, snapshots.clone())
        .expect("register claims");
    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &state_dir.join("swd.db"),
            policy: allow_all_policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "p5-swd").expect("builtin"),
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
    (started, ext, composition, snapshots, listener)
}

/// Phase 5 verification: Bare `INT-9722` in a Context whose bundle is tampered (`SW_EXTENSION_DIGEST`)
/// returns `youtrack:INT-9722` + `coverage = unavailable` + `lookup_warning` in `< 1 s` with
/// `restarts == 0`, while a healthy sibling Context continues serving live titles (`checked`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p5_bare_key_degrades_in_broken_context_while_sibling_context_serves_live() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (m_text, s_text) =
        manifest_with_matchers("p5-yt", "youtrack", &["youtrack"], &["INT"], true);
    let m_dig = sw_digest::digest::<sw_digest::Bundle>(&m_text).expect("digest");
    let exe = ticket_script("p5-yt", "youtrack", &m_dig.to_string(), "LiveTitle");
    stage_bundle(&bundles_dir, "p5-yt", &m_text, &s_text, &exe);

    let mut cfg = sw_config::Config::default();
    for name in ["ctx-a", "ctx-b"] {
        cfg.contexts.insert(
            name.into(),
            sw_config::ContextConfig {
                integrations: Some(sw_config::ContextIntegrationsConfig {
                    youtrack_base_url: Some(format!("https://{name}.example.test")),
                    ticket_prefixes: BTreeMap::from([("INT".into(), "youtrack".into())]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
    }
    let contexts = swd::tickets::TicketContextMap::from_config(&cfg);
    let (started, ext, _comp, _snaps, _sock) =
        open_p5_daemon(dir.path(), &bundles_dir, contexts, false);

    let ctx_a: ContextId = "ctx-a".parse().expect("ctx-a");
    let ctx_b: ContextId = "ctx-b".parse().expect("ctx-b");

    let start_a = run_intent(
        &started.daemon,
        "start-a",
        bundle::START,
        json!({"bundle": "p5-yt"}),
        ctx_a.clone(),
    )
    .await;
    assert!(matches!(
        start_a.state,
        OperationState::Settled(Terminal::Succeeded)
    ));

    let sess_b = ext
        .roles()
        .session_in("p5-yt", &ctx_b)
        .expect("session ctx-b");
    sess_b.availability().mark_unavailable(
        sw_kernel::Reason::new("SW_EXTENSION_DIGEST"),
        Arc::<str>::from("executable sha256 mismatch in ctx-b"),
        None,
        SystemClock.now(),
        None,
    );

    let began = SystemClock.now();
    let op_b = run_intent(
        &started.daemon,
        "resolve-b",
        "tickets.resolve.v1",
        json!({"input": "INT-9722"}),
        ctx_b.clone(),
    )
    .await;
    let elapsed = SystemClock.now().duration_since(began);
    assert!(
        elapsed < SignedDuration::from_secs(1),
        "expected < 1s degradation, took {elapsed:?}"
    );
    assert_eq!(op_b.restarts.get(), 0);
    assert!(matches!(
        op_b.state,
        OperationState::Settled(Terminal::Succeeded)
    ));
    let out_b = &op_b.result.as_ref().expect("result b").output;
    assert_eq!(out_b["reference"]["canonical"], json!("youtrack:INT-9722"));
    assert_eq!(out_b["coverage"], json!("unavailable"));
    assert!(
        out_b["lookup_warning"]
            .as_str()
            .unwrap_or("")
            .contains("SW_EXTENSION_DIGEST"),
        "expected SW_EXTENSION_DIGEST in lookup_warning: {out_b:?}"
    );

    let op_a = run_intent(
        &started.daemon,
        "resolve-a",
        "tickets.resolve.v1",
        json!({"input": "INT-9722"}),
        ctx_a.clone(),
    )
    .await;
    let out_a = &op_a.result.as_ref().expect("result a").output;
    assert_eq!(out_a["reference"]["canonical"], json!("youtrack:INT-9722"));
    assert_eq!(out_a["title"], json!("LiveTitle INT-9722"));
    assert_eq!(out_a["coverage"], json!("checked"));

    started.daemon.stop();
    let _ = started.thread.join();
}

/// Phase 5 verification: Hot-swapping a ticket bundle from Generation v1 to v2 retains v1
/// attribution on the cached snapshot title while `provenance.reference` attributes the v2 link
/// that answered `resolve`. Also verifies `fetch = false` reports `coverage = unchecked`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p5_hot_swap_v2_resolve_retains_v1_cached_title_attribution() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (m_text, s_text) =
        manifest_with_matchers("p5-prov", "youtrack", &["youtrack"], &["INT"], false);
    let m_dig = sw_digest::digest::<sw_digest::Bundle>(&m_text).expect("digest");
    let exe_v1 = ticket_script("p5-prov", "youtrack", &m_dig.to_string(), "V1Title");
    let exe_v1_sha = sha256_hex(&exe_v1);
    let gen_v1 = installed::generation(&m_dig, &exe_v1_sha)
        .expect("gen v1")
        .to_string();
    stage_bundle(&bundles_dir, "p5-prov", &m_text, &s_text, &exe_v1);

    let (started, ext, _comp, _snaps, _sock) = open_p5_daemon(
        dir.path(),
        &bundles_dir,
        swd::tickets::TicketContextMap::default(),
        false,
    );

    let start_v1 = run_intent(
        &started.daemon,
        "start-v1",
        bundle::START,
        json!({"bundle": "p5-prov"}),
        ContextId::default(),
    )
    .await;
    assert!(matches!(
        start_v1.state,
        OperationState::Settled(Terminal::Succeeded)
    ));

    let op_v1 = run_intent(
        &started.daemon,
        "resolve-v1",
        "tickets.resolve.v1",
        json!({"input": "youtrack:INT-1"}),
        ContextId::default(),
    )
    .await;
    let out_v1 = &op_v1.result.as_ref().expect("res v1").output;
    assert_eq!(out_v1["title"], json!("V1Title INT-1"));
    assert_eq!(out_v1["coverage"], json!("checked"));
    assert_eq!(
        out_v1["provenance"]["reference"]["generation"],
        json!(gen_v1)
    );
    assert_eq!(
        out_v1["provenance"]["snapshot"]["generation"],
        json!(gen_v1)
    );
    assert_eq!(
        out_v1["provenance"]["field_provenance"]["title"]["generation"],
        json!(gen_v1)
    );

    let op_nofetch = run_intent(
        &started.daemon,
        "resolve-nofetch",
        "tickets.resolve.v1",
        json!({"input": "youtrack:INT-1", "fetch": false}),
        ContextId::default(),
    )
    .await;
    let out_nf = &op_nofetch.result.as_ref().expect("res nofetch").output;
    assert_eq!(out_nf["coverage"], json!("unchecked"));
    assert_eq!(out_nf["cached"], json!(true));
    assert_eq!(
        out_nf["provenance"]["snapshot"]["generation"],
        json!(gen_v1)
    );

    // Hot-swap the RoleSession to a synthetic v2 link answering `ticket.resolve` directly.
    let gen_v2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let (host_io, bundle_io) = tokio::io::duplex(64 * 1024);
    let (bundle_r, bundle_w) = tokio::io::split(bundle_io);
    let (host_r, host_w) = tokio::io::split(host_io);
    let session = ext
        .roles()
        .session_in("p5-prov", &ContextId::default())
        .expect("session");
    let (conn, _inbox) = sw_bundle::frame::Conn::open(tokio::io::BufReader::new(host_r), host_w);
    let limit = Arc::new(sw_bundle::limit::Limit::new(4));
    let _epoch_v2 = session.attach(conn, limit, gen_v2.to_owned(), None);

    let v2_task = tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let mut reader = BufReader::new(bundle_r);
        let mut writer = bundle_w;
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            if let Ok(msg) = serde_json::from_str::<Value>(line.trim()) {
                let id = msg["id"].clone();
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {"ticket": {"source": "youtrack", "id": "INT-1", "canonical_key": "youtrack:INT-1"}}
                });
                let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                let _ = writer.flush().await;
            }
            line.clear();
        }
    });

    let op_v2 = run_intent(
        &started.daemon,
        "resolve-v2",
        "tickets.resolve.v1",
        json!({"input": "youtrack:INT-1"}),
        ContextId::default(),
    )
    .await;
    let out_v2 = &op_v2.result.as_ref().expect("res v2").output;
    assert_eq!(out_v2["cached"], json!(true));
    assert_eq!(out_v2["title"], json!("V1Title INT-1"));
    assert_eq!(
        out_v2["provenance"]["reference"]["generation"],
        json!(gen_v2),
        "reference provenance must attribute v2 link: {out_v2:?}"
    );
    assert_eq!(
        out_v2["provenance"]["snapshot"]["generation"],
        json!(gen_v1),
        "cached v1 title must retain v1 attribution after v2 resolve: {out_v2:?}"
    );
    assert_eq!(
        out_v2["provenance"]["field_provenance"]["title"]["generation"],
        json!(gen_v1)
    );

    v2_task.abort();
    started.daemon.stop();
    let _ = started.thread.join();
}

/// Phase 5 verification: Dual-source Context routes via versioned matchers without a broken source
/// masking a healthy sibling, short-circuits broken sources in `tickets.snapshots.observe.v1`, and
/// fails clearly on colliding explicit prefix matchers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p5_dual_source_routing_short_circuit_and_collision_refusal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (m_yt, s_yt) =
        manifest_with_matchers("broken-yt", "youtrack", &["youtrack"], &["INT"], false);
    let d_yt = sw_digest::digest::<sw_digest::Bundle>(&m_yt).expect("digest");
    let exe_yt = ticket_script("broken-yt", "youtrack", &d_yt.to_string(), "YT");
    let yt_path = stage_bundle(&bundles_dir, "broken-yt", &m_yt, &s_yt, &exe_yt);
    std::fs::write(&yt_path, b"#!/bin/sh\necho bad\n").expect("tamper yt");

    let (m_gh, s_gh) = manifest_with_matchers("healthy-gh", "github", &["github"], &["GH"], false);
    let d_gh = sw_digest::digest::<sw_digest::Bundle>(&m_gh).expect("digest");
    let exe_gh = ticket_script("healthy-gh", "github", &d_gh.to_string(), "GHTitle");
    stage_bundle(&bundles_dir, "healthy-gh", &m_gh, &s_gh, &exe_gh);

    let (started, ext, _comp, _snaps, _sock) = open_p5_daemon(
        dir.path(),
        &bundles_dir,
        swd::tickets::TicketContextMap::default(),
        false,
    );
    let start_gh = run_intent(
        &started.daemon,
        "start-gh",
        bundle::START,
        json!({"bundle": "healthy-gh"}),
        ContextId::default(),
    )
    .await;
    assert!(matches!(
        start_gh.state,
        OperationState::Settled(Terminal::Succeeded)
    ));
    ext.roles()
        .session_in("broken-yt", &ContextId::default())
        .expect("yt session")
        .availability()
        .mark_unavailable(
            sw_kernel::Reason::new("SW_EXTENSION_DIGEST"),
            Arc::<str>::from("executable mismatch"),
            None,
            SystemClock.now(),
            None,
        );

    let res_gh = run_intent(
        &started.daemon,
        "resolve-gh",
        "tickets.resolve.v1",
        json!({"input": "github:GH-1"}),
        ContextId::default(),
    )
    .await;
    let out_gh = &res_gh.result.as_ref().expect("gh res").output;
    assert_eq!(out_gh["title"], json!("GHTitle GH-1"));
    assert_eq!(out_gh["coverage"], json!("checked"));

    let obs_id = match started
        .daemon
        .submit(Intent {
            principal: "p5@host".parse().expect("p"),
            delegation: None,
            parent: None,
            key: IntentKey::new("obs-dual").expect("k"),
            capability: CapabilityName::new("tickets.snapshots.observe.v1").expect("c"),
            arguments: json!({
                "tickets": ["youtrack:INT-1", "youtrack:INT-2", "youtrack:INT-3", "github:GH-1", "github:GH-2"]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit")
    {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("unexpected {other:?}"),
    };
    let mut changes = started.daemon.feed().changes();
    let obs_op = loop {
        changes.borrow_and_update();
        if let Some(op) = started.daemon.operation(obs_id).await.expect("op")
            && op.record.result.is_some()
        {
            break op.record;
        }
        changes.changed().await.expect("feed");
    };
    let obs_out = &obs_op.result.as_ref().expect("obs result").output;
    assert_eq!(
        obs_out["fetched"],
        json!(2),
        "healthy sibling must still refresh: {obs_out:?}"
    );
    assert_eq!(
        obs_out["failed"],
        json!(3),
        "broken source tickets counted failed: {obs_out:?}"
    );
    assert!(
        obs_out["short_circuited"].as_u64().unwrap_or(0) >= 2,
        "expected remaining broken-yt tickets short-circuited: {obs_out:?}"
    );
    assert_eq!(obs_out["coverage"], json!("partial"));

    started.daemon.stop();
    let _ = started.thread.join();

    // Part B: Colliding explicit prefix matchers refuse clearly with ambiguity error.
    let dir2 = tempfile::tempdir().expect("tempdir2");
    let bdir2 = dir2.path().join("bundles");
    for (id, kind) in [("pack-a", "youtrack"), ("pack-b", "jira")] {
        let (m, s) = manifest_with_matchers(id, kind, &[kind], &["INT"], false);
        let d = sw_digest::digest::<sw_digest::Bundle>(&m).expect("dig");
        let exe = ticket_script(id, kind, &d.to_string(), id);
        stage_bundle(&bdir2, id, &m, &s, &exe);
    }
    let (started2, _ext2, _comp2, _snaps2, _sock2) = open_p5_daemon(
        dir2.path(),
        &bdir2,
        swd::tickets::TicketContextMap::default(),
        false,
    );
    let ambig = run_intent(
        &started2.daemon,
        "resolve-ambig",
        "tickets.resolve.v1",
        json!({"input": "INT-42"}),
        ContextId::default(),
    )
    .await;
    assert!(
        matches!(ambig.state, OperationState::Settled(Terminal::Failed(_))),
        "colliding exact matchers must refuse clearly, got {:?}",
        ambig.state
    );
    let err_msg = ambig
        .result
        .as_ref()
        .and_then(|r| r.error.as_ref())
        .map(|e| e.message.as_str())
        .unwrap_or("");
    assert!(
        err_msg.contains("ambiguous"),
        "expected ambiguity refusal message, got {err_msg:?}"
    );
    started2.daemon.stop();
    let _ = started2.thread.join();
}

/// Performance Gate P4:
/// - 5 Contexts (`ctx-1`..`ctx-5`) each receive an independent per-Context schedule & bucket.
/// - >32 referenced tickets (40) in `ctx-1` all get refreshed across 2 runs via fairness cursor.
/// - Settling `claims.assert.v1` in `ctx-1` dispatches ZERO triggers in `ctx-2`..`ctx-5`.
/// - Removing `ctx-5` cancels its orphaned schedule cleanly while keeping `ctx-1`..`ctx-4` alive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p5_gate_p4_five_contexts_gt32_tickets_fairness_zero_cross_context_trigger_and_cleanup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (m_text, s_text) =
        manifest_with_matchers("p4-pack", "youtrack", &["youtrack"], &["INT"], false);
    let m_dig = sw_digest::digest::<sw_digest::Bundle>(&m_text).expect("digest");
    let exe = ticket_script("p4-pack", "youtrack", &m_dig.to_string(), "P4Title");
    stage_bundle(&bundles_dir, "p4-pack", &m_text, &s_text, &exe);

    let mut cfg = sw_config::Config::default();
    let ctx_names = ["ctx-1", "ctx-2", "ctx-3", "ctx-4", "ctx-5"];
    for name in ctx_names {
        cfg.contexts.insert(
            name.into(),
            sw_config::ContextConfig {
                integrations: Some(sw_config::ContextIntegrationsConfig {
                    ticket_prefixes: BTreeMap::from([("INT".into(), "youtrack".into())]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
    }
    let contexts = swd::tickets::TicketContextMap::from_config(&cfg);
    let (started, _ext, composition, snapshots, _sock) =
        open_p5_daemon(dir.path(), &bundles_dir, contexts, true);

    let start_op = run_intent(
        &started.daemon,
        "start-p4",
        bundle::START,
        json!({"bundle": "p4-pack"}),
        ContextId::default(),
    )
    .await;
    assert!(matches!(
        start_op.state,
        OperationState::Settled(Terminal::Succeeded)
    ));

    // Gate P4: seed 264 claims in ctx-1 (>256 claims-View page boundary!): claims 1..=256 hold
    // `INT-001..=INT-256` on page 1, while claims 257..=264 hold `AAA-001..=AAA-008` on page 2
    // (alphabetically first in `inputs` so run 1 refreshes them ONLY if the observer genuinely
    // walks page 2 via `omissions.continuation`).
    let ctx_1: ContextId = "ctx-1".parse().expect("ctx-1");
    for i in 1..=264 {
        let ticket_id = if i <= 256 {
            format!("INT-{i:03}")
        } else {
            format!("AAA-{:03}", i - 256)
        };
        let op = run_intent(
            &started.daemon,
            &format!("claim-264-{i:03}"),
            "claims.assert.v1",
            json!({
                "subject": format!("res_{i:03}"),
                "type": "implements",
                "object": {"kind": "reference", "source": "youtrack", "id": ticket_id}
            }),
            ctx_1.clone(),
        )
        .await;
        assert!(matches!(
            op.state,
            OperationState::Settled(Terminal::Succeeded)
        ));
    }
    // Populate >32 ticket claims (36 each) in ctx-2..ctx-5 too (Gate P4 multi-Context load).
    for (idx, name) in ctx_names[1..].iter().enumerate() {
        let ctx: ContextId = name.parse().expect("ctx");
        for j in 1..=36 {
            let op = run_intent(
                &started.daemon,
                &format!("claim-{name}-{j}"),
                "claims.assert.v1",
                json!({
                    "subject": format!("res_{name}_{j}"),
                    "type": "implements",
                    "object": {"kind": "reference", "source": "youtrack", "id": format!("INT-{}", 1000 + idx * 100 + j)}
                }),
                ctx.clone(),
            )
            .await;
            assert!(matches!(
                op.state,
                OperationState::Settled(Terminal::Succeeded)
            ));
        }
    }

    let submitted = started
        .daemon
        .submit_schedules_with_contexts(&composition.schedules, &composition.schedule_contexts)
        .await;
    let mut schedule_ops: BTreeMap<String, sw_kernel::OperationId> = BTreeMap::new();
    for (name, res) in submitted {
        let op_id = match res.expect("schedule submit") {
            Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
            other => panic!("unexpected schedule {name}: {other:?}"),
        };
        schedule_ops.insert(name, op_id);
    }

    let schedule_runs = |op: &sw_core::OperationRead| -> usize {
        op.journal
            .iter()
            .filter(|e| {
                matches!(
                    e.body,
                    sw_kernel::Body::Admitted(sw_kernel::Admitted::NextRead { .. })
                )
            })
            .count()
    };
    let schedule_triggers = |op: &sw_core::OperationRead| -> usize {
        op.journal
            .iter()
            .filter(|e| {
                matches!(
                    e.body,
                    sw_kernel::Body::Admitted(sw_kernel::Admitted::Trigger { .. })
                )
            })
            .count()
    };

    let mut changes = started.daemon.feed().changes();
    let mut initial_runs: BTreeMap<String, usize> = BTreeMap::new();
    loop {
        changes.borrow_and_update();
        let mut all_ready = true;
        for name in ctx_names {
            let sched_name = format!("tickets-snapshots-{name}");
            let op_id = schedule_ops[&sched_name];
            let Some(op) = started.daemon.operation(op_id).await.expect("op") else {
                all_ready = false;
                break;
            };
            let runs = schedule_runs(&op);
            if runs == 0 || op.record.effect_open || op.record.waiting.is_none() {
                all_ready = false;
                break;
            }
            let bucket = op
                .record
                .schedule
                .as_ref()
                .expect("schedule")
                .recorded
                .budget
                .as_str();
            assert_eq!(bucket, format!("source:tickets:snapshots@ctx:{name}"));
            initial_runs.insert(name.to_owned(), runs);
        }
        if all_ready {
            break;
        }
        changes.changed().await.expect("feed");
    }
    let ctx1_ticket_key = |i: usize| -> String {
        if i <= 256 {
            format!("youtrack:INT-{i:03}")
        } else {
            format!("youtrack:AAA-{:03}", i - 256)
        }
    };
    let cached_after_run1: usize = (1..=264)
        .filter(|&i| snapshots.get_in(&ctx_1, &ctx1_ticket_key(i)).is_some())
        .count();
    assert_eq!(
        cached_after_run1, 32,
        "first run in ctx-1 should cache first 32 of 264 tickets"
    );
    // Verify the `claims` View for ctx-1 genuinely spans >1 page of 256 rows and that AAA-001
    // lives strictly on page 2 (not present on page 1).
    let claims_p1 = started
        .daemon
        .view(sw_kernel::ViewRequest {
            view: "claims".into(),
            context: ctx_1.clone(),
            budget: sw_kernel::Budget {
                rows: Some(256),
                bytes: Some(512 * 1024),
            },
            ..Default::default()
        })
        .await
        .expect("claims page 1");
    assert!(
        claims_p1.omissions.continuation.is_some(),
        "Gate P4: ctx-1 claims must span >1 256-row page"
    );
    let page1_has_aaa = claims_p1
        .rows
        .iter()
        .any(|r| r.to_string().contains("AAA-001"));
    assert!(
        !page1_has_aaa,
        "Gate P4: AAA-001 must reside on page 2 of claims View, not page 1"
    );
    assert!(
        snapshots.get_in(&ctx_1, "youtrack:AAA-001").is_some()
            && snapshots.get_in(&ctx_1, "youtrack:AAA-008").is_some(),
        "Gate P4: observer must walk page 2 via continuation and refresh second-page tickets AAA-001..=AAA-008"
    );
    assert!(
        snapshots.get_in(&ctx_1, "youtrack:INT-025").is_none(),
        "ticket INT-025 (33rd alphabetically after AAA-001..008 + INT-001..024) waits for run 2 cursor advance"
    );
    // Verify ctx-2..ctx-5 each refreshed their first fair window of 32 out of 36 tickets on run 1.
    for (idx, name) in ctx_names[1..].iter().enumerate() {
        let ctx: ContextId = name.parse().expect("ctx");
        let cached: usize = (1..=36)
            .filter(|j| {
                snapshots
                    .get_in(&ctx, &format!("youtrack:INT-{}", 1000 + idx * 100 + j))
                    .is_some()
            })
            .count();
        assert_eq!(
            cached, 32,
            "{name} must refresh strictly 32 of its 36 referenced tickets on run 1"
        );
    }

    // Gate P4 independent cross-Context trigger check: assert a default-Context claim FIRST and
    // verify BEFORE triggering ctx-1 that ctx-1..ctx-5 received ZERO triggers from default!
    let default_trigger = run_intent(
        &started.daemon,
        "claim-trigger-default",
        "claims.assert.v1",
        json!({
            "subject": "res_default_trigger",
            "type": "implements",
            "object": {"kind": "reference", "source": "youtrack", "id": "INT-999"}
        }),
        ContextId::default(),
    )
    .await;
    assert!(matches!(
        default_trigger.state,
        OperationState::Settled(Terminal::Succeeded)
    ));
    for name in ctx_names {
        let op_id = schedule_ops[&format!("tickets-snapshots-{name}")];
        let op = started
            .daemon
            .operation(op_id)
            .await
            .expect("op")
            .expect("exists");
        assert_eq!(
            schedule_triggers(&op),
            0,
            "default-Context claim must dispatch 0 triggers to {name} (checked before ctx-1 trigger)"
        );
    }

    let trigger_op = run_intent(
        &started.daemon,
        "claim-trigger-ctx-1",
        "claims.assert.v1",
        json!({
            "subject": "res_trigger",
            "type": "implements",
            "object": {"kind": "reference", "source": "youtrack", "id": "INT-264"}
        }),
        ctx_1.clone(),
    )
    .await;
    assert!(matches!(
        trigger_op.state,
        OperationState::Settled(Terminal::Succeeded)
    ));

    let ctx1_op_id = schedule_ops["tickets-snapshots-ctx-1"];
    let ctx1_first_runs = initial_runs["ctx-1"];
    loop {
        changes.borrow_and_update();
        let op = started
            .daemon
            .operation(ctx1_op_id)
            .await
            .expect("op")
            .expect("exists");
        if schedule_runs(&op) > ctx1_first_runs && !op.record.effect_open {
            break;
        }
        changes.changed().await.expect("feed");
    }

    let cached_after_run2: usize = (1..=264)
        .filter(|&i| snapshots.get_in(&ctx_1, &ctx1_ticket_key(i)).is_some())
        .count();
    assert_eq!(
        cached_after_run2, 64,
        "fairness cursor must advance cleanly from 32 to 64 across 264 paginated claims"
    );
    assert!(
        snapshots.get_in(&ctx_1, "youtrack:INT-025").is_some()
            && snapshots.get_in(&ctx_1, "youtrack:INT-056").is_some(),
        "run 2 must advance into tickets INT-025..=INT-056"
    );

    for name in &ctx_names[1..] {
        let sched_name = format!("tickets-snapshots-{name}");
        let op = started
            .daemon
            .operation(schedule_ops[&sched_name])
            .await
            .expect("op")
            .expect("exists");
        assert!(
            !op.record.effect_open,
            "Gate P4: trigger in ctx-1 must not start effect in {name}"
        );
        assert_eq!(
            schedule_runs(&op),
            initial_runs[*name],
            "Gate P4: trigger in ctx-1 must dispatch 0 runs in {name}"
        );
        assert_eq!(
            schedule_triggers(&op),
            0,
            "Gate P4: trigger in ctx-1 must record 0 triggers in {name}"
        );
    }

    let active: BTreeSet<ContextId> = ["default", "ctx-1", "ctx-2", "ctx-3", "ctx-4"]
        .into_iter()
        .map(|s| s.parse().expect("ctx"))
        .collect();
    let cap = CapabilityName::new(swd::tickets::SNAPSHOTS_OBSERVE_CAPABILITY).expect("cap");
    let cancelled = started
        .daemon
        .cancel_orphaned_context_schedules(&cap, &active)
        .await
        .expect("cancel orphaned schedules");
    assert_eq!(cancelled, 1, "expected exactly ctx-5 schedule cancelled");
    let ctx5_id = schedule_ops["tickets-snapshots-ctx-5"];
    loop {
        changes.borrow_and_update();
        let op = started
            .daemon
            .operation(ctx5_id)
            .await
            .expect("op")
            .expect("exists");
        if op.record.settled() {
            assert!(matches!(
                op.record.state,
                OperationState::Settled(Terminal::Cancelled)
            ));
            break;
        }
        changes.changed().await.expect("feed");
    }

    for name in &ctx_names[..4] {
        let op = started
            .daemon
            .operation(schedule_ops[&format!("tickets-snapshots-{name}")])
            .await
            .expect("op")
            .expect("exists");
        assert!(!op.record.settled(), "{name} schedule must remain live");
    }

    started.daemon.stop();
    let _ = started.thread.join();
}

/// Gate P3 & Context isolation regression:
/// - Context A `ready` never masks Context B's failed start in `modules` View.
/// - Default-Context failures never leak to named Contexts.
/// - Bounded `modules` View page time stays flat as unrelated settled history grows 10x.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p4_gate_p3_context_isolation_and_flat_bounded_modules_page() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundles_dir = dir.path().join("bundles");
    let (m_text, s_text) =
        manifest_with_matchers("p3-iso", "youtrack", &["youtrack"], &["INT"], true);
    let m_dig = sw_digest::digest::<sw_digest::Bundle>(&m_text).expect("digest");
    let exe = ticket_script("p3-iso", "youtrack", &m_dig.to_string(), "IsoTitle");
    let exe_path = stage_bundle(&bundles_dir, "p3-iso", &m_text, &s_text, &exe);
    // Also stage 50 distinct unrelated bundles (with tampered executables) so Gate P3 exercises
    // BOTH 10x tenant/failure growth AND 50+ offered generations in the `offered_by_bundle` index!
    for idx in 0..50 {
        let extra_id = format!("p3-extra-{idx}");
        let (em, es) = manifest_with_matchers(&extra_id, "youtrack", &["youtrack"], &["EXT"], true);
        let ed = sw_digest::digest::<sw_digest::Bundle>(&em).expect("extra digest");
        let eexe = ticket_script(&extra_id, "youtrack", &ed.to_string(), "ExtraTitle");
        let epath = stage_bundle(&bundles_dir, &extra_id, &em, &es, &eexe);
        std::fs::write(&epath, b"#!/bin/sh\necho bad-extra\n").expect("tamper extra");
    }

    let cfg = sw_config::Config::default();
    let contexts = swd::tickets::TicketContextMap::from_config(&cfg);
    let (started, _ext, _comp, _snaps, _sock) =
        open_p5_daemon(dir.path(), &bundles_dir, contexts, false);

    let ctx_a: ContextId = "ctx-a".parse().expect("ctx-a");
    let ctx_b: ContextId = "ctx-b".parse().expect("ctx-b");
    let caller: Principal = "user@host".parse().expect("caller");

    // Start succeeds in ctx-a.
    let ok_a = run_intent(
        &started.daemon,
        "p3-start-a",
        bundle::START,
        json!({"bundle": "p3-iso"}),
        ctx_a.clone(),
    )
    .await;
    assert!(matches!(
        ok_a.state,
        OperationState::Settled(Terminal::Succeeded)
    ));

    // Tamper executable so starts in ctx-b and default Context fail with SW_EXTENSION_DIGEST.
    std::fs::write(&exe_path, b"#!/bin/sh\necho bad\n").expect("tamper");
    let fail_b = run_intent(
        &started.daemon,
        "p3-start-b",
        bundle::START,
        json!({"bundle": "p3-iso"}),
        ctx_b.clone(),
    )
    .await;
    assert!(matches!(
        fail_b.state,
        OperationState::Settled(Terminal::Failed(_))
    ));
    let fail_def = run_intent(
        &started.daemon,
        "p3-start-default",
        bundle::START,
        json!({"bundle": "p3-iso"}),
        ContextId::default(),
    )
    .await;
    assert!(matches!(
        fail_def.state,
        OperationState::Settled(Terminal::Failed(_))
    ));

    // ctx-a sees `ready` and does NOT see ctx-b or default failures.
    let page_a = started
        .daemon
        .view(sw_kernel::ViewRequest {
            view: bundle::VIEW.into(),
            context: ctx_a.clone(),
            principal: Some(caller.clone()),
            ..Default::default()
        })
        .await
        .expect("view ctx-a");
    assert_eq!(
        page_a.rows.len(),
        1,
        "ctx-a should see only its own row: {:?}",
        page_a.rows
    );
    assert_eq!(page_a.rows[0]["state"], "ready");

    // ctx-b sees `failed` — NOT masked by ctx-a's `ready`!
    let page_b = started
        .daemon
        .view(sw_kernel::ViewRequest {
            view: bundle::VIEW.into(),
            context: ctx_b.clone(),
            principal: Some(caller.clone()),
            ..Default::default()
        })
        .await
        .expect("view ctx-b");
    assert_eq!(
        page_b.rows.len(),
        1,
        "ctx-b should see only its own failed row: {:?}",
        page_b.rows
    );
    assert_eq!(page_b.rows[0]["state"], "failed");
    assert_eq!(page_b.rows[0]["reason"], "SW_EXTENSION_DIGEST");

    // Unrelated ctx-c sees ZERO rows (default-Context failure must NOT leak to named Contexts!).
    let ctx_c: ContextId = "ctx-c".parse().expect("ctx-c");
    let page_c = started
        .daemon
        .view(sw_kernel::ViewRequest {
            view: bundle::VIEW.into(),
            context: ctx_c.clone(),
            principal: Some(caller.clone()),
            ..Default::default()
        })
        .await
        .expect("view ctx-c");
    assert!(
        page_c.rows.is_empty(),
        "named ctx-c must not see default-Context or sibling failures: {:?}",
        page_c.rows
    );

    // Gate P3 flat-scaling check: compare median bounded `modules` View page latency across
    // 10x tenant growth (5 unrelated tenants vs 50 unrelated tenants, each with settled claims
    // AND a recorded module failure populating the Context-indexed failure map).
    let measure_median_page = |daemon: sw_core::Daemon, ctx: ContextId, who: Principal| async move {
        let mut samples = Vec::with_capacity(5);
        for _ in 0..5 {
            let start = SystemClock.now();
            let page = daemon
                .view(sw_kernel::ViewRequest {
                    view: bundle::VIEW.into(),
                    context: ctx.clone(),
                    principal: Some(who.clone()),
                    budget: sw_kernel::Budget {
                        rows: Some(10),
                        bytes: None,
                    },
                    ..Default::default()
                })
                .await
                .expect("bounded view");
            assert_eq!(page.rows.len(), 1);
            samples.push(SystemClock.now().duration_since(start));
        }
        samples.sort();
        samples[samples.len() / 2]
    };
    let seed_tenants = |daemon: sw_core::Daemon, range: std::ops::Range<usize>| async move {
        for t in range {
            let tenant_ctx: ContextId = format!("tenant-{t}").parse().expect("tenant ctx");
            // Populate unrelated Context's failure index entry on its own distinct offered bundle.
            let fail_t = run_intent(
                &daemon,
                &format!("p3-fail-t{t}"),
                bundle::START,
                json!({"bundle": format!("p3-extra-{t}")}),
                tenant_ctx.clone(),
            )
            .await;
            assert!(matches!(
                fail_t.state,
                OperationState::Settled(Terminal::Failed(_))
            ));
            for i in 0..10 {
                let op = run_intent(
                    &daemon,
                    &format!("p3-hist-t{t}-{i}"),
                    "claims.assert.v1",
                    json!({
                        "subject": format!("res_t{t}_{i}"),
                        "type": "implements",
                        "object": {"kind": "reference", "source": "youtrack", "id": format!("INT-{t}{i}")}
                    }),
                    tenant_ctx.clone(),
                )
                .await;
                assert!(matches!(
                    op.state,
                    OperationState::Settled(Terminal::Succeeded)
                ));
            }
        }
    };
    seed_tenants(started.daemon.clone(), 0..5).await;
    let healthy_1x =
        measure_median_page(started.daemon.clone(), ctx_a.clone(), caller.clone()).await;
    let failed_1x =
        measure_median_page(started.daemon.clone(), ctx_b.clone(), caller.clone()).await;
    seed_tenants(started.daemon.clone(), 5..50).await;
    let healthy_10x =
        measure_median_page(started.daemon.clone(), ctx_a.clone(), caller.clone()).await;
    let failed_10x = measure_median_page(started.daemon.clone(), ctx_b.clone(), caller).await;
    let healthy_bound =
        SignedDuration::from_millis((healthy_1x.as_millis() * 4 + 25).min(150) as i64);
    assert!(
        healthy_10x <= healthy_bound && healthy_10x < SignedDuration::from_millis(150),
        "P3 (healthy ctx): 10x tenant + failure-index growth median latency ({healthy_10x:?}) did not remain flat vs 1x ({healthy_1x:?})"
    );
    let failed_bound =
        SignedDuration::from_millis((failed_1x.as_millis() * 4 + 25).min(150) as i64);
    assert!(
        failed_10x <= failed_bound && failed_10x < SignedDuration::from_millis(150),
        "P3 (failed ctx): 10x tenant + failure-index growth median latency ({failed_10x:?}) did not remain flat vs 1x ({failed_1x:?})"
    );

    started.daemon.stop();
    let _ = started.thread.join();
}
