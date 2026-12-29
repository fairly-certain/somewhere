//! Wave-3 Slice W3-R13 acceptance gates for `daemon/extensions/`:
//!   1. Regular-file `.previous` cleanup during recovery + same-generation reapply preserving `.previous`.
//!   2. Failed `.current` publish preserving pre-existing claims while undoing ONLY newly added ones.
//!   3. Corrupted executable bytes inside pre-existing `<digest>/` detected and repaired via `ReplacedStashed`.
//!   4. Reinstalling signed `v1` with `trust: Untrusted` updates `install.json` in-place (preserving exe
//!      inode) and rolls `install.json` back to `Trusted` if `write_current_pointer` fails.

use std::collections::{BTreeMap, VecDeque};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_extensions::installed::{self, Trust};
use sw_extensions::signature;
use sw_extensions::upgrade::{BundleFetcher, FetchedBundle};
use sw_kernel::{ContextId, Principal};

use super::r7_gates::{QueueFetcher, TX_BUNDLE, TX_PING_CAP, build_tx_bundle_parts};
use super::r12_gates::{fetched_tx, register_upgrade, write_tx_dir};
use crate::{
    allow_policy, obj_schema, sha256_hex, start_stock_daemon_with_claims,
    start_stock_daemon_with_runtime, submit_and_settle, write_wrapper,
};

fn build_tx_bundle_with_claims(
    version: &str,
    view_name: &str,
    claims: &[(&str, Value)],
    self_exe: &Path,
) -> (String, String, String, Vec<u8>) {
    let (schema_digest, schema) = obj_schema();
    let mut schemas = BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema);
    let claim_types: Vec<Value> = claims
        .iter()
        .map(|(name, claim_schema)| {
            json!({
                "name": name,
                "subject_kind": "machine",
                "role": "about",
                "cardinality": "one",
                "object": {"kind": "value", "schema": claim_schema}
            })
        })
        .collect();
    let manifest = json!({
        "bundle": TX_BUNDLE,
        "version": version,
        "publisher": "forge",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
        "configuration": schema_digest,
        "secrets": [],
        "devices": [],
        "permissions": [],
        "network": [],
        "optional": [],
        "requires": [],
        "limits": {"in_flight": 1},
        "views": [{
            "view": view_name,
            "capability": TX_PING_CAP,
            "rows": "/rows",
            "key": "/id",
            "replace": false
        }],
        "claim_types": claim_types,
        "provides": [{
            "capability": TX_PING_CAP,
            "summary": "Ping tx bundle with claims.",
            "effect": "repeatable_read",
            "schema_in": schema_digest,
            "schema_out": schema_digest,
            "error_schema": schema_digest,
            "cancellation": ["before_effect", "during_effect"],
            "concurrency": "none",
            "leases": [],
            "when_busy": "reject",
            "steerable": [],
            "timeout_seconds": 30,
            "max_result_bytes": 65536,
            "callers": ["tool"],
            "prerequisites": [],
            "presentation": {"form": "schema", "renderer": null},
            "examples": [{"arguments": {}}],
            "selection": {"use_when": "Testing per-attempt claim ownership rollback."}
        }]
    });
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("manifest");
    let schemas_text = serde_json::to_string_pretty(&schemas).expect("schemas");
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let tmp_wrap = tempfile::tempdir().expect("wrap");
    let exe_bytes = write_wrapper(
        &tmp_wrap.path().join(TX_BUNDLE),
        self_exe,
        &["--w3d-tx", version, &manifest_digest.to_string()],
    );
    (
        manifest_digest.to_string(),
        manifest_text,
        schemas_text,
        exe_bytes,
    )
}

// ---------------------------------------------------------------------------
// Gate 1: Regular-file `.previous` recovery + same-generation reapply preserves `.previous`
// ---------------------------------------------------------------------------

pub(crate) fn run_regular_file_previous_and_same_gen_reapply_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(TX_BUNDLE);
        let self_exe = std::env::current_exe().expect("self exe");

        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-r13-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        write_tx_dir(&bundle_dir.join(&v1_hex), &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");

        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-r13-view", None, &self_exe);
        let v2_fetch = fetched_tx("2.0.0", m2_text, s2_text, e2_bytes);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(VecDeque::from([
            v2_fetch.clone(),
            v2_fetch,
        ]))));

        let default_ctx = ContextId::default();
        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |composer, ext, bdir, cdir, wdir, confine, clock| {
                register_upgrade(
                    composer,
                    ext,
                    [bdir, cdir, wdir],
                    confine,
                    clock,
                    Arc::clone(&fetcher),
                );
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("example@mac".into());

        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal,
            "r13-1-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            start_v1.record.state.as_str(),
            "succeeded",
            "signed v1 start must succeed: {:?}",
            start_v1.record.result
        );

        // 1. Upgrade v1 -> v2 so `.current == v2` and `.previous == v1`.
        let up_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "r13-1-up-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(up_v2.record.state.as_str(), "succeeded");

        // 2. Reapply the SAME active generation (v2 -> v2): MUST NOT clobber `.previous` (v1)!
        let reapply_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "r13-1-reapply-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(reapply_v2.record.state.as_str(), "succeeded");
        let reapply_out = &reapply_v2.record.result.as_ref().expect("res").output;
        assert_eq!(reapply_out["previous_preserved"], json!(true));
        let previous_dir = bundle_dir.join(".previous");
        assert_eq!(
            installed::read(&previous_dir)
                .expect("read preserved .previous")
                .generation,
            gen1,
            "same-generation reapply v2 -> v2 must preserve distinct v1 in .previous"
        );

        // 3. Corrupt `.previous` into a regular file while `.previous.old` holds valid `v1`.
        let prev_old = bundle_dir.join(".previous.old");
        std::fs::rename(&previous_dir, &prev_old).expect("stash v1 into .previous.old");
        std::fs::write(&previous_dir, b"stray-regular-file").expect("write stray file at .previous");
        assert!(previous_dir.is_file() && prev_old.is_dir());

        let rb = submit_and_settle(
            daemon,
            person.clone(),
            "r13-1-rollback",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            rb.record.state.as_str(),
            "succeeded",
            "rollback must remove stray regular-file .previous and recover v1 from .previous.old: {:?}",
            rb.record.result
        );
        assert!(!prev_old.exists() && !previous_dir.exists());

        let ping = submit_and_settle(
            daemon,
            person,
            "r13-1-ping-v1",
            TX_PING_CAP,
            json!({}),
            default_ctx,
        )
        .await;
        assert_eq!(ping.record.state.as_str(), "succeeded");
        assert_eq!(
            ping.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 2: Failed `.current` publish preserves pre-existing claims, undoes ONLY new ones
// ---------------------------------------------------------------------------

pub(crate) fn run_failed_current_preserves_preexisting_claims_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(TX_BUNDLE);
        let self_exe = std::env::current_exe().expect("self exe");
        let claim_types = sw_claims::ClaimTypeRegistry::new();

        // v1 registers `acme.shared.v1`.
        let (m1_dig, m1_text, s1_text, e1_bytes) = build_tx_bundle_with_claims(
            "1.0.0",
            "v1-c-view",
            &[("acme.shared.v1", json!({"type": "string"}))],
            &self_exe,
        );
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        write_tx_dir(&bundle_dir.join(&v1_hex), &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");

        // v2 also declares `acme.shared.v1` (keeps v1's original owner via `.or_insert`).
        let (_, m2_text, s2_text, e2_bytes) = build_tx_bundle_with_claims(
            "2.0.0",
            "v2-c-view",
            &[("acme.shared.v1", json!({"type": "string"}))],
            &self_exe,
        );
        // v3 declares BOTH pre-existing `acme.shared.v1` AND new `acme.attempt_only.v1`.
        let (_, m3_text, s3_text, e3_bytes) = build_tx_bundle_with_claims(
            "3.0.0",
            "v3-c-view",
            &[
                ("acme.shared.v1", json!({"type": "string"})),
                ("acme.attempt_only.v1", json!({"type": "string"})),
            ],
            &self_exe,
        );
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(VecDeque::from([
            fetched_tx("2.0.0", m2_text, s2_text, e2_bytes),
            fetched_tx("3.0.0", m3_text, s3_text, e3_bytes),
        ]))));

        let default_ctx = ContextId::default();
        let stock = start_stock_daemon_with_claims(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Some(claim_types.clone()),
            Vec::new(),
            |composer, ext, bdir, cdir, wdir, confine, clock| {
                register_upgrade(
                    composer,
                    ext,
                    [bdir, cdir, wdir],
                    confine,
                    clock,
                    Arc::clone(&fetcher),
                );
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("example@mac".into());

        // Start v1 and upgrade v1 -> v2 (both declare `acme.shared.v1`).
        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal,
            "r13-2-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            start_v1.record.state.as_str(),
            "succeeded",
            "signed v1 start must succeed: {:?}",
            start_v1.record.result
        );
        assert!(claim_types.get_type("acme.shared.v1").is_some());

        let up_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "r13-2-up-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(up_v2.record.state.as_str(), "succeeded");
        assert!(claim_types.get_type("acme.shared.v1").is_some());

        // Block `.current` publication with a directory at `.current.upgrade.tmp`.
        let blocker = bundle_dir.join(".current.upgrade.tmp");
        std::fs::create_dir_all(&blocker).expect("mkdir blocker");

        // 1. Upgrade to v3 (declaring `acme.shared.v1` + `acme.attempt_only.v1`) fails at Step 5:
        //    `acme.shared.v1` MUST remain registered while `acme.attempt_only.v1` MUST be undone!
        let up_v3_fail = submit_and_settle(
            daemon,
            person.clone(),
            "r13-2-up-v3-fail",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "3.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(up_v3_fail.record.state.as_str(), "failed");
        assert!(
            claim_types.get_type("acme.shared.v1").is_some(),
            "pre-existing shared claim type must NOT be unregistered on failed candidate upgrade"
        );
        assert!(
            claim_types.get_type("acme.attempt_only.v1").is_none(),
            "new claim type added only by failed attempt must be unregistered"
        );

        // 2. Rollback to v1 (whose generation digest IS the original owner of `acme.shared.v1`)
        //    also fails at Step 5: per-attempt owner ensures `acme.shared.v1` STILL stays registered!
        let rb_v1_fail = submit_and_settle(
            daemon,
            person,
            "r13-2-rb-v1-fail",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx,
        )
        .await;
        std::fs::remove_dir_all(&blocker).expect("rm blocker");
        assert_eq!(rb_v1_fail.record.state.as_str(), "failed");
        assert!(
            claim_types.get_type("acme.shared.v1").is_some(),
            "failed rollback to original owner digest must NOT delete pre-existing shared claim type"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 3: Corrupted executable bytes in pre-existing `<v1>/` detected & repaired
// ---------------------------------------------------------------------------

pub(crate) fn run_corrupted_existing_executable_repaired_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(TX_BUNDLE);
        let self_exe = std::env::current_exe().expect("self exe");

        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-corrupt-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        let gen1_dir = bundle_dir.join(&v1_hex);
        write_tx_dir(&gen1_dir, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");

        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-corrupt-view", None, &self_exe);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(VecDeque::from([
            fetched_tx("2.0.0", m2_text, s2_text, e2_bytes),
            fetched_tx("1.0.0", m1_text, s1_text, e1_bytes),
        ]))));

        let default_ctx = ContextId::default();
        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |composer, ext, bdir, cdir, wdir, confine, clock| {
                register_upgrade(
                    composer,
                    ext,
                    [bdir, cdir, wdir],
                    confine,
                    clock,
                    Arc::clone(&fetcher),
                );
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("example@mac".into());

        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "r13-3-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            start_v1.record.state.as_str(),
            "succeeded",
            "signed v1 start must succeed: {:?}",
            start_v1.record.result
        );

        // Upgrade to v2, then corrupt `<bundle>/<v1_hex>/<TX_BUNDLE>` while leaving `install.json` untouched!
        let up_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "r13-3-up-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(up_v2.record.state.as_str(), "succeeded");

        let v1_exe = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&v1_exe, b"#!/bin/sh\necho CORRUPTED\n").expect("corrupt v1 exe");
        std::fs::set_permissions(&v1_exe, std::fs::Permissions::from_mode(0o755))
            .expect("chmod corrupt");
        assert_ne!(
            sha256_hex(&std::fs::read(&v1_exe).expect("read corrupt")),
            e1_sha
        );

        // Upgrade back to v1 -> MUST detect corrupted executable bytes and repair via ReplacedStashed!
        let up_v1 = submit_and_settle(
            daemon,
            person.clone(),
            "r13-3-up-v1-repair",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "1.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            up_v1.record.state.as_str(),
            "succeeded",
            "re-upgrading onto corrupted <v1>/ must repair cleanly: {:?}",
            up_v1.record.result
        );
        assert_eq!(
            sha256_hex(&std::fs::read(&v1_exe).expect("read repaired")),
            e1_sha,
            "repaired executable on disk must match expected SHA-256"
        );

        // Stop & restart v1 to verify `host.rs` starts the repaired on-disk executable cleanly!
        let stop = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "r13-3-stop-v1",
            sw_kernel::bundle::STOP,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(stop.record.state.as_str(), "succeeded");

        let restart = submit_and_settle(
            daemon,
            daemon_principal,
            "r13-3-restart-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            restart.record.state.as_str(),
            "succeeded",
            "repaired v1 must start cleanly after stop: {:?}",
            restart.record.result
        );
        let ping = submit_and_settle(
            daemon,
            person,
            "r13-3-ping-v1",
            TX_PING_CAP,
            json!({}),
            default_ctx,
        )
        .await;
        assert_eq!(ping.record.state.as_str(), "succeeded");
        assert_eq!(
            ping.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 4: Reinstalling signed `v1` with `trust: Untrusted` updates `install.json`
//         in-place (preserving exe inode) & rolls back on `.current` failure
// ---------------------------------------------------------------------------

pub(super) fn build_signed_python_tx_bundle(
    version: &str,
    keys_dir: &Path,
    config_dir: &Path,
) -> (String, String, String, Vec<u8>, String, String) {
    let (schema_digest, schema) = obj_schema();
    let mut schemas = BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema);
    let manifest = json!({
        "bundle": TX_BUNDLE,
        "version": version,
        "publisher": "forge",
        "host": "subprocess",
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
        "configuration": schema_digest,
        "secrets": [],
        "devices": [],
        "permissions": [],
        "network": [],
        "optional": [],
        "requires": [],
        "limits": {"in_flight": 1},
        "provides": [{
            "capability": TX_PING_CAP,
            "summary": "Self-contained signed python tx bundle.",
            "effect": "repeatable_read",
            "schema_in": schema_digest,
            "schema_out": schema_digest,
            "error_schema": schema_digest,
            "cancellation": ["before_effect", "during_effect"],
            "concurrency": "none",
            "leases": [],
            "when_busy": "reject",
            "steerable": [],
            "timeout_seconds": 30,
            "max_result_bytes": 65536,
            "callers": ["tool"],
            "prerequisites": [],
            "presentation": {"form": "schema", "renderer": null},
            "examples": [{"arguments": {}}],
            "selection": {"use_when": "Testing signed trust change on reused generation."}
        }]
    });
    let manifest_text = serde_json::to_string_pretty(&manifest).expect("manifest");
    let schemas_text = serde_json::to_string_pretty(&schemas).expect("schemas");
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text).expect("digest");
    let py_script = format!(
        r#"#!/usr/bin/python3
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "hello":
        res = {{"protocol": 2, "bundle": "{manifest_digest}", "capabilities": ["{TX_PING_CAP}"]}}
    elif m == "probe":
        res = {{"ready": True}}
    elif m == "invoke":
        res = {{"data": {{"version": "{version}"}}, "summary": "ok"}}
    else:
        res = {{}}
    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": res}}) + "\n")
    sys.stdout.flush()
"#
    );
    let exe_bytes = py_script.into_bytes();
    let exe_sha = sha256_hex(&exe_bytes);

    std::fs::create_dir_all(keys_dir).expect("mkdir keys");
    let keygen = |args: &[&str]| {
        let out = std::process::Command::new("ssh-keygen")
            .args(args)
            .current_dir(keys_dir)
            .output()
            .expect("ssh-keygen");
        assert!(out.status.success(), "ssh-keygen {args:?}: {out:?}");
    };
    keygen(&["-q", "-t", "ed25519", "-N", "", "-C", "pub", "-f", "key"]);
    let platform = sw_extensions::manifest::platform();
    let statement = signature::Statement {
        bundle: TX_BUNDLE,
        version,
        platform: &platform,
        manifest: manifest_digest.to_string(),
        schemas: signature::schemas_digest(&schemas_text).expect("schemas digest"),
        executable_sha256: &exe_sha,
    }
    .text()
    .expect("statement");
    std::fs::write(keys_dir.join("statement"), statement).expect("write statement");
    keygen(&[
        "-q",
        "-Y",
        "sign",
        "-f",
        "key",
        "-n",
        signature::NAMESPACE,
        "statement",
    ]);
    let bundle_sig = std::fs::read_to_string(keys_dir.join("statement.sig")).expect("read sig");
    let pub_key = std::fs::read_to_string(keys_dir.join("key.pub")).expect("read pub");
    let signer = "publisher@test".to_owned();
    std::fs::create_dir_all(config_dir).expect("mkdir config");
    std::fs::write(
        signature::signers_path(config_dir),
        format!("{signer} namespaces=\"{}\" {pub_key}", signature::NAMESPACE),
    )
    .expect("write bundle-signers");

    (
        manifest_digest.to_string(),
        manifest_text,
        schemas_text,
        exe_bytes,
        bundle_sig,
        signer,
    )
}

pub(crate) fn run_reinstall_signed_trust_update_and_rollback_gate() {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);
    if let Err(why) = sw_extensions::scope::available(runtime_dir.as_deref()) {
        // Tier-2 untrusted confinement requires Linux `bwrap` + systemd user scope;
        // skip cleanly on macOS or headless CI containers without a user bus.
        eprintln!(
            "skipping reinstall_signed_v1_updates_trust_in_place_and_rolls_back_on_current_failure: {why}"
        );
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(TX_BUNDLE);
        let config_dir = tmp.path().join("config");

        let (m1_dig, m1_text, s1_text, e1_bytes, sig_text, signer) =
            build_signed_python_tx_bundle("1.0.0", &tmp.path().join("keys"), &config_dir);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        let gen1_dir = bundle_dir.join(&v1_hex);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::write(gen1_dir.join(signature::SIGNATURE), &sig_text).expect("sig");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted",
                "signer": signer
            })
            .to_string(),
        )
        .expect("install");
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");
        let original_exe_ino = std::fs::metadata(&exe_path).expect("stat exe").ino();

        let signed_fetch = FetchedBundle {
            manifest_json: m1_text,
            schemas_json: s1_text,
            executable_name: TX_BUNDLE.into(),
            executable_sha256: e1_sha,
            executable_bytes: e1_bytes,
            bundle_sig: Some(sig_text),
            conformance_json: None,
            conformance_sig: None,
            signer: Some(signer),
            version: "1.0.0".into(),
            resolved_reference: Some("mock://r7-tx-pack:1.0.0".into()),
        };
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(VecDeque::from([
            signed_fetch.clone(),
            signed_fetch,
        ]))));

        let default_ctx = ContextId::default();
        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |composer, ext, bdir, cdir, wdir, confine, clock| {
                super::r12_gates::register_upgrade_with_trust(
                    composer,
                    ext,
                    [bdir, cdir, wdir],
                    confine,
                    clock,
                    Arc::clone(&fetcher),
                    Trust::Untrusted,
                );
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("example@mac".into());

        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal,
            "r13-4-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            start_v1.record.state.as_str(),
            "succeeded",
            "signed v1 start must succeed: {:?}",
            start_v1.record.result
        );
        assert_eq!(
            installed::read(&gen1_dir).expect("read initial").trust,
            Trust::Trusted
        );

        // 1. Reinstall same signed v1 with `trust: "untrusted"`, blocked at `write_current_pointer`:
        //    MUST roll back `<v1>/install.json` to `Trust::Trusted` and keep executable inode unchanged!
        let blocker = bundle_dir.join(".current.upgrade.tmp");
        std::fs::create_dir_all(&blocker).expect("mkdir blocker");

        let up_fail = submit_and_settle(
            daemon,
            person.clone(),
            "r13-4-trust-untrusted-fail",
            sw_extensions::upgrade::CAPABILITY,
            json!({
                "bundle": TX_BUNDLE,
                "version": "1.0.0",
                "action": "upgrade",
                "trust": "untrusted"
            }),
            default_ctx.clone(),
        )
        .await;
        std::fs::remove_dir_all(&blocker).expect("rm blocker");

        assert_eq!(
            up_fail.record.state.as_str(),
            "failed",
            "blocked .current write must roll back trust change: {:?}",
            up_fail.record.result
        );
        assert_eq!(
            installed::read(&gen1_dir)
                .expect("read rolled-back install.json")
                .trust,
            Trust::Trusted,
            "failed upgrade must roll back install.json trust to Trusted"
        );
        assert_eq!(
            std::fs::metadata(&exe_path)
                .expect("stat exe after fail")
                .ino(),
            original_exe_ino,
            "in-place reuse must never touch executable inode"
        );

        // 2. Unblocked reinstall with `trust: "untrusted"` MUST persist `Trust::Untrusted` on disk
        //    while STILL keeping the executable inode unchanged!
        let up_ok = submit_and_settle(
            daemon,
            person,
            "r13-4-trust-untrusted-ok",
            sw_extensions::upgrade::CAPABILITY,
            json!({
                "bundle": TX_BUNDLE,
                "version": "1.0.0",
                "action": "upgrade",
                "trust": "untrusted"
            }),
            default_ctx,
        )
        .await;
        assert_eq!(
            up_ok.record.state.as_str(),
            "succeeded",
            "unblocked reinstall with trust=untrusted must succeed: {:?}",
            up_ok.record.result
        );
        assert_eq!(
            installed::read(&gen1_dir)
                .expect("read updated install.json")
                .trust,
            Trust::Untrusted,
            "in-place reuse must persist updated trust=untrusted to install.json"
        );
        assert_eq!(
            std::fs::metadata(&exe_path)
                .expect("stat exe after ok")
                .ino(),
            original_exe_ino,
            "in-place reuse must preserve executable inode when updating install.json"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 5: Nested-first boot order, orphan `.<digest>.old` cleanup, and
//         `Untrusted -> Trusted` exact 5-file parity with conformance.json
// ---------------------------------------------------------------------------

pub(crate) fn run_nested_boot_orphan_cleanup_and_untrusted_to_trusted_sync_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let self_exe = std::env::current_exe().expect("self exe");

        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-p2-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);

        // 1. Nested-first boot load order + orphan `.<v1_hex>.old` cleanup:
        let boot_bundles = tmp.path().join("boot-bundles");
        let boot_bdir = boot_bundles.join(TX_BUNDLE);
        let boot_nested = boot_bdir.join(&v1_hex);
        let boot_orphan = boot_bdir.join(format!(".{v1_hex}.old"));
        write_tx_dir(&boot_bdir, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        write_tx_dir(&boot_nested, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        write_tx_dir(&boot_orphan, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        assert!(!boot_bdir.join(installed::CURRENT).exists());

        let loaded = installed::load_from_roots(&[boot_bundles.as_path()], &Default::default());
        let found = loaded
            .installed
            .iter()
            .find(|i| i.generation == gen1)
            .expect("v1 loaded");
        assert_eq!(
            found.dir, boot_nested,
            "load_from_roots must prefer nested <v1_hex>/ over flat root when both hold identical v1"
        );
        assert!(
            !boot_orphan.exists() && boot_nested.is_dir(),
            "recover_interrupted_generations must remove leftover .<v1_hex>.old when valid <v1_hex>/ exists"
        );

        // 2. Fable's P2 direction: `<v1_hex>/` on disk starts `Untrusted` with `old-signer@example`,
        //    stale `bundle.sig`, and `conformance: None`; daemon runs `v2`; upgrading `v2 -> v1`
        //    as `Trusted` with `conformance_json = Some(...)` and `signer = None` / `bundle_sig = None`
        //    must reuse `<v1_hex>/` in-place, update `install.json` + `conformance.json`, and remove
        //    stale `bundle.sig` (exact 5-file parity)!
        let bundles = tmp.path().join("bundles");
        let bundle_dir = bundles.join(TX_BUNDLE);
        let gen1_dir = bundle_dir.join(&v1_hex);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let v1_exe = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&v1_exe, &e1_bytes).expect("e1");
        std::fs::set_permissions(&v1_exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::write(gen1_dir.join(signature::SIGNATURE), b"stale-old-sig").expect("stale sig");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "untrusted",
                "signer": "old-signer@example"
            })
            .to_string(),
        )
        .expect("untrusted install");
        let original_v1_exe_ino = std::fs::metadata(&v1_exe).expect("stat v1 exe").ino();

        let (m2_dig, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-p2-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let gen2 = installed::generation(&m2_dig.parse().expect("digest"), &e2_sha).expect("gen2");
        let v2_hex = installed::digest_dir_name(&gen2);
        write_tx_dir(&bundle_dir.join(&v2_hex), &m2_text, &s2_text, &e2_bytes, &e2_sha);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v2_hex).expect("write .current v2");

        let conformance_body = json!({
            "bundle": TX_BUNDLE,
            "generation": gen1.to_string(),
            "executable_sha256": e1_sha,
            "passed": true,
            "suite": "w3-r13",
            "counts": { "passed": 1, "failed": 0, "skipped": 0 },
            "lines": [{ "parts": [{ "outcome": "pass" }] }]
        })
        .to_string();
        let expected_conformance = format!("sha256:{}", sha256_hex(conformance_body.as_bytes()));
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(VecDeque::from([
            FetchedBundle {
                manifest_json: m1_text,
                schemas_json: s1_text,
                executable_name: TX_BUNDLE.into(),
                executable_sha256: e1_sha,
                executable_bytes: e1_bytes,
                bundle_sig: None,
                conformance_json: Some(conformance_body),
                conformance_sig: None,
                signer: None,
                version: "1.0.0".into(),
                resolved_reference: Some("mock://r7-tx-pack:1.0.0".into()),
            },
        ]))));

        let default_ctx = ContextId::default();
        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default"]),
            Vec::new(),
            |composer, ext, bdir, cdir, wdir, confine, clock| {
                register_upgrade(
                    composer,
                    ext,
                    [bdir, cdir, wdir],
                    confine,
                    clock,
                    Arc::clone(&fetcher),
                );
            },
        )
        .await;
        let daemon = &stock.started.daemon;
        let daemon_principal = Principal::Daemon(daemon.info().id);
        let person = Principal::Person("example@mac".into());

        let start_v2 = submit_and_settle(
            daemon,
            daemon_principal,
            "r13-5-start-v2",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE, "digest": gen2.to_string()}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v2.record.state.as_str(), "succeeded");

        let up_v1 = submit_and_settle(
            daemon,
            person,
            "r13-5-up-v1-trusted-conformance",
            sw_extensions::upgrade::CAPABILITY,
            json!({
                "bundle": TX_BUNDLE,
                "version": "1.0.0",
                "action": "upgrade",
                "trust": "trusted"
            }),
            default_ctx,
        )
        .await;
        assert_eq!(
            up_v1.record.state.as_str(),
            "succeeded",
            "v2 -> v1 trusted upgrade with conformance must succeed: {:?}",
            up_v1.record.result
        );

        let persisted = installed::read(&gen1_dir).expect("read persisted v1");
        assert_eq!(persisted.trust, Trust::Trusted);
        assert_eq!(
            persisted.signer.as_deref(),
            Some("test-publisher@example"),
            "old signer must be replaced by the newly verified signer"
        );
        assert_eq!(
            persisted.conformance.as_deref(),
            Some(expected_conformance.as_str()),
            "conformance digest must be persisted to install.json"
        );
        assert!(
            gen1_dir.join(sw_extensions::class::CONFORMANCE).is_file(),
            "conformance.json must be synced into reused <v1_hex>/"
        );
        let synced_sig =
            std::fs::read_to_string(gen1_dir.join(signature::SIGNATURE)).expect("synced bundle.sig");
        assert_ne!(
            synced_sig.trim(),
            "stale-old-sig",
            "stale bundle.sig must be replaced by verified signature"
        );
        assert_eq!(
            std::fs::metadata(&v1_exe).expect("stat v1 exe after").ino(),
            original_v1_exe_ino,
            "executable inode must stay unchanged during in-place metadata sync"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}
