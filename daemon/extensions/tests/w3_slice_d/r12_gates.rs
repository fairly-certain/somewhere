//! Wave-3 Slice W3-R12 acceptance gates for `daemon/extensions/`:
//!   1. Mid-rotation crash recovery when `.current == v2`, `.previous == v2`, `.previous.old == v1`.
//!   2. Failed `.current` publication undoing candidate `ClaimTypeRegistry` registrations.
//!   3. In-place reuse of verified `<digest>/` (zero rename/inode churn) + `.<digest>.old` startup recovery.
//!   4. Coexisting flat `v1` + `<bundle>/sha256-<v1>` upgraded to `v2` preserving pinned `v1`.

use std::collections::{BTreeMap, VecDeque};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_extensions::installed;
use sw_extensions::upgrade::{BundleFetcher, FetchedBundle};
use sw_kernel::{ContextId, Principal};

use super::r7_gates::{QueueFetcher, TX_BUNDLE, TX_PING_CAP, build_tx_bundle_parts};
use crate::{
    allow_policy, obj_schema, sha256_hex, start_stock_daemon_with_claims,
    start_stock_daemon_with_runtime, submit_and_settle, write_wrapper,
};

pub(super) fn write_tx_dir(dir: &Path, m_text: &str, s_text: &str, e_bytes: &[u8], e_sha: &str) {
    std::fs::create_dir_all(dir).expect("mkdir tx dir");
    std::fs::write(dir.join(installed::MANIFEST), m_text).expect("write manifest");
    std::fs::write(dir.join(installed::SCHEMAS), s_text).expect("write schemas");
    let exe_path = dir.join(TX_BUNDLE);
    std::fs::write(&exe_path, e_bytes).expect("write exe");
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).expect("chmod exe");
    std::fs::write(
        dir.join(installed::INSTALL),
        serde_json::to_string_pretty(&json!({
            "executable": TX_BUNDLE,
            "executable_sha256": e_sha,
            "trust": "trusted"
        }))
        .expect("pretty install"),
    )
    .expect("write install");
}

pub(super) fn fetched_tx(
    version: &str,
    m_text: String,
    s_text: String,
    e_bytes: Vec<u8>,
) -> FetchedBundle {
    let e_sha = sha256_hex(&e_bytes);
    FetchedBundle {
        manifest_json: m_text,
        schemas_json: s_text,
        executable_name: TX_BUNDLE.into(),
        executable_sha256: e_sha,
        executable_bytes: e_bytes,
        bundle_sig: None,
        conformance_json: None,
        conformance_sig: None,
        signer: None,
        version: version.into(),
        resolved_reference: Some(format!("mock://r7-tx-pack:{version}")),
    }
}

fn build_tx_bundle_with_claim_schema(
    version: &str,
    view_name: &str,
    claim_type: &str,
    claim_schema: Value,
    self_exe: &Path,
) -> (String, String, String, Vec<u8>) {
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
        "views": [{
            "view": view_name,
            "capability": TX_PING_CAP,
            "rows": "/rows",
            "key": "/id",
            "replace": false
        }],
        "claim_types": [{
            "name": claim_type,
            "subject_kind": "machine",
            "role": "about",
            "cardinality": "one",
            "object": {"kind": "value", "schema": claim_schema}
        }],
        "provides": [{
            "capability": TX_PING_CAP,
            "summary": "Ping tx bundle with claim type.",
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
            "selection": {"use_when": "Testing claim rollback on failed .current write."}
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

fn copy_dir_plain(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("mkdir dst");
    for entry in std::fs::read_dir(src).expect("readdir src") {
        let entry = entry.expect("entry");
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let meta = std::fs::symlink_metadata(&from).expect("stat");
        if meta.is_dir() {
            copy_dir_plain(&from, &to);
        } else {
            std::fs::copy(&from, &to).expect("copy file");
            std::fs::set_permissions(&to, meta.permissions()).expect("chmod");
        }
    }
}

pub(super) fn register_upgrade(
    composer: &mut sw_core::Composer,
    ext: &sw_extensions::Extensions,
    dirs: [&Path; 3],
    confine: sw_extensions::confine::Confine,
    clock: Arc<dyn sw_compute::Clock>,
    fetcher: Arc<dyn BundleFetcher>,
) {
    register_upgrade_with_trust(
        composer,
        ext,
        dirs,
        confine,
        clock,
        fetcher,
        sw_extensions::installed::Trust::Trusted,
    );
}

pub(super) fn register_upgrade_with_trust(
    composer: &mut sw_core::Composer,
    ext: &sw_extensions::Extensions,
    dirs: [&Path; 3],
    confine: sw_extensions::confine::Confine,
    clock: Arc<dyn sw_compute::Clock>,
    fetcher: Arc<dyn BundleFetcher>,
    trust: sw_extensions::installed::Trust,
) {
    let [bundles_dir, config_dir, work_dir] = dirs;
    composer.adapter("swd");
    let daemon_slot = composer.daemon();
    let upgrade_decl = sw_extensions::upgrade::declaration(
        sw_extensions::upgrade::UpgradeSettings {
            bundles_dir: bundles_dir.to_path_buf(),
            config_dir: config_dir.to_path_buf(),
            work_dir: work_dir.to_path_buf(),
            fetcher: crate::auto_sign_fetcher(config_dir.to_path_buf(), fetcher),
            providers: Default::default(),
            desired_trust: BTreeMap::from([(TX_BUNDLE.into(), trust)]),
            ceilings: Default::default(),
            kill_group: Arc::new(crate::kill_group),
            confine,
            now: Arc::new(move || clock.now()),
            default_drain_timeout: std::time::Duration::from_secs(5),
            probe_timeout: std::time::Duration::from_secs(5),
            modules: Some(Arc::clone(ext.modules())),
            daemon: daemon_slot,
        },
        "swd",
    )
    .expect("upgrade decl");
    composer.capability(upgrade_decl);
}

// ---------------------------------------------------------------------------
// Gate 1: Mid-Rotation Crash (`.current == v2`, `.previous == v2`, `.previous.old == v1`)
// ---------------------------------------------------------------------------

pub(crate) fn run_mid_rotation_crash_recovers_v1_gate() {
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
            build_tx_bundle_parts("1.0.0", "v1-midrot-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        write_tx_dir(
            &bundle_dir.join(&v1_hex),
            &m1_text,
            &s1_text,
            &e1_bytes,
            &e1_sha,
        );
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");

        let (m2_dig, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-midrot-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let gen2 = installed::generation(&m2_dig.parse().expect("digest"), &e2_sha).expect("gen2");
        let v2_hex = installed::digest_dir_name(&gen2);
        let fetcher: Arc<dyn BundleFetcher> =
            Arc::new(QueueFetcher(Mutex::new(VecDeque::from([fetched_tx(
                "2.0.0", m2_text, s2_text, e2_bytes,
            )]))));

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
            "midrot-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        let up_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "midrot-up-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(up_v2.record.state.as_str(), "succeeded");

        // Simulate crash during `v2 -> v3` after rotating `v2 -> .previous` (stashing `v1 -> .previous.old`)
        // and BEFORE publishing `v3 -> .current`: `.current == v2`, `.previous == v2`, `.previous.old == v1`.
        let previous_dir = bundle_dir.join(".previous");
        let prev_old = bundle_dir.join(".previous.old");
        std::fs::rename(&previous_dir, &prev_old).expect("stash v1 into .previous.old");
        copy_dir_plain(&bundle_dir.join(&v2_hex), &previous_dir);
        assert_eq!(
            installed::read(&previous_dir)
                .expect("read .previous")
                .generation,
            gen2
        );
        assert_eq!(
            installed::read(&prev_old)
                .expect("read .previous.old")
                .generation,
            gen1
        );

        let rb = submit_and_settle(
            daemon,
            person.clone(),
            "midrot-rollback",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            rb.record.state.as_str(),
            "succeeded",
            "rollback must recover v1 from .previous.old: {:?}",
            rb.record.result
        );
        assert!(
            !prev_old.exists(),
            ".previous.old must be consumed on recovery"
        );

        let ping = submit_and_settle(
            daemon,
            person.clone(),
            "midrot-ping-v1",
            TX_PING_CAP,
            json!({}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(ping.record.state.as_str(), "succeeded");
        assert_eq!(
            ping.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0"),
            "rollback must restore v1 (1.0.0), never v2 (2.0.0)"
        );

        let rb_second = submit_and_settle(
            daemon,
            person,
            "midrot-rollback-second-no-prev",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx,
        )
        .await;
        assert_eq!(rb_second.record.state.as_str(), "failed");
        assert_eq!(
            rb_second
                .record
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .map(|e| e.reason.as_str()),
            Some(sw_extensions::upgrade::NO_PREVIOUS.as_str()),
            "second rollback after recovering v1 must return NO_PREVIOUS"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 2: Failed `.current` Publication Undoes Candidate Claim Registration
// ---------------------------------------------------------------------------

pub(crate) fn run_failed_current_publish_undoes_candidate_claims_gate() {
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

        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-claims-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        write_tx_dir(
            &bundle_dir.join(&v1_hex),
            &m1_text,
            &s1_text,
            &e1_bytes,
            &e1_sha,
        );
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");

        // v2 declares `acme.uncommitted.v1` with `string` schema (will fail during `.current` write).
        let (_, m2_text, s2_text, e2_bytes) = build_tx_bundle_with_claim_schema(
            "2.0.0",
            "v2-claims-view",
            "acme.uncommitted.v1",
            json!({"type": "string"}),
            &self_exe,
        );
        // v3 declares `acme.uncommitted.v1` with a DIFFERENT (`integer`) schema: succeeds ONLY if
        // v2's uncommitted registration was undone on rollback!
        let (_, m3_text, s3_text, e3_bytes) = build_tx_bundle_with_claim_schema(
            "3.0.0",
            "v3-claims-view",
            "acme.uncommitted.v1",
            json!({"type": "integer"}),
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

        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal,
            "claims-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        // Place a directory at `.current.upgrade.tmp` so `write_atomic(.current)` fails in Step 5
        // AFTER Step 4's `register_claims` succeeded!
        let blocker = bundle_dir.join(".current.upgrade.tmp");
        std::fs::create_dir_all(&blocker).expect("mkdir blocker");

        let up_v2_fail = submit_and_settle(
            daemon,
            person.clone(),
            "claims-up-v2-fail",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        std::fs::remove_dir_all(&blocker).expect("rm blocker");

        assert_eq!(
            up_v2_fail.record.state.as_str(),
            "failed",
            "blocked .current write must fail and roll back"
        );
        let fail_msg = up_v2_fail
            .record
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| e.message.as_str())
            .unwrap_or("");
        assert!(
            fail_msg.contains(".current"),
            "v2 must fail specifically at Step 5 write_current_pointer (after register_claims), got: {fail_msg}"
        );
        assert!(
            claim_types.get_type("acme.uncommitted.v1").is_none(),
            "failed .current publication must unregister uncommitted candidate claim types"
        );

        // Now upgrade to v3 with a DIFFERENT schema for `acme.uncommitted.v1` -> must succeed cleanly!
        let up_v3 = submit_and_settle(
            daemon,
            person,
            "claims-up-v3-ok",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "3.0.0", "action": "upgrade"}),
            default_ctx,
        )
        .await;
        assert_eq!(
            up_v3.record.state.as_str(),
            "succeeded",
            "subsequent bundle with different schema must succeed without TypeConflict: {:?}",
            up_v3.record.result
        );
        assert!(claim_types.get_type("acme.uncommitted.v1").is_some());

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 3: In-Place Reuse of Verified `<digest>/` + Startup `.<digest>.old` Recovery
// ---------------------------------------------------------------------------

pub(crate) fn run_reuse_verified_generation_and_startup_recovery_gate() {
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
            build_tx_bundle_parts("1.0.0", "v1-reuse-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        let gen1_dir = bundle_dir.join(&v1_hex);
        let mut v1_fetched = fetched_tx("1.0.0", m1_text.clone(), s1_text.clone(), e1_bytes.clone());
        crate::sign_fetched_if_unsigned(&tmp.path().join("config"), &mut v1_fetched);
        write_tx_dir(&gen1_dir, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(
            gen1_dir.join(sw_extensions::signature::SIGNATURE),
            v1_fetched.bundle_sig.as_deref().expect("sig"),
        )
        .expect("write v1 sig");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            format!(
                "{{\n  \"executable\": \"{TX_BUNDLE}\",\n  \"executable_sha256\": \"{e1_sha}\",\n  \"trust\": \"trusted\",\n  \"signer\": \"{}\"\n}}",
                v1_fetched.signer.as_deref().expect("signer")
            ),
        )
        .expect("write signed v1 install");
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");
        let original_v1_ino = std::fs::metadata(&gen1_dir).expect("stat gen1").ino();

        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-reuse-view", None, &self_exe);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(VecDeque::from([
            fetched_tx("2.0.0", m2_text, s2_text, e2_bytes),
            v1_fetched,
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
            "reuse-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        // Upgrade v1 -> v2, then upgrade back v2 -> v1 onto already-valid `<bundle>/<v1_hex>/`.
        let up_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "reuse-up-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(up_v2.record.state.as_str(), "succeeded");

        let up_v1 = submit_and_settle(
            daemon,
            person,
            "reuse-up-v1",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "1.0.0", "action": "upgrade"}),
            default_ctx,
        )
        .await;
        assert_eq!(up_v1.record.state.as_str(), "succeeded");
        assert_eq!(
            std::fs::metadata(&gen1_dir).expect("stat gen1 after").ino(),
            original_v1_ino,
            "verified content-addressed <digest>/ must be reused in-place with identical inode"
        );
        assert!(!bundle_dir.join(format!(".{v1_hex}.old")).exists());

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();

        // Startup stash recovery: simulate crash leaving `.<v1_hex>.old` with `<v1_hex>` absent.
        let crash_tmp = tempfile::tempdir().expect("crash tmp");
        let crash_bundles = crash_tmp.path().join("bundles");
        let crash_bdir = crash_bundles.join(TX_BUNDLE);
        let stashed = crash_bdir.join(format!(".{v1_hex}.old"));
        write_tx_dir(&stashed, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(crash_bdir.join(installed::CURRENT), &v1_hex).expect("write .current");
        assert!(!crash_bdir.join(&v1_hex).exists());

        let loaded = installed::load_from_roots(&[crash_bundles.as_path()], &Default::default());
        assert!(
            crash_bdir.join(&v1_hex).is_dir() && !stashed.exists(),
            "load_from_roots must recover .<digest>.old back to <digest> at boot"
        );
        assert!(
            loaded.installed.iter().any(|inst| inst.generation == gen1),
            "recovered generation must load cleanly at boot"
        );
    });
}

// ---------------------------------------------------------------------------
// Gate 4: Coexisting Flat `v1` + `<bundle>/sha256-<v1>` Upgraded to `v2`
// ---------------------------------------------------------------------------

pub(crate) fn run_coexisting_flat_and_prefixed_v1_survives_upgrade_gate() {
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

        // Install v1 BOTH flat in `<bundle>/` AND content-addressed in `<bundle>/sha256-<v1_hex>/`
        // (no `.current` file, so `current_dir` selects legacy flat root and upgrade runs `clean_flat_root`!).
        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-coexist-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_digest = gen1.to_string();
        let v1_prefixed = format!("sha256-{}", installed::digest_dir_name(&gen1));
        let prefixed_dir = bundle_dir.join(&v1_prefixed);
        write_tx_dir(&bundle_dir, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        write_tx_dir(&prefixed_dir, &m1_text, &s1_text, &e1_bytes, &e1_sha);

        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-coexist-view", None, &self_exe);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(VecDeque::from([
            fetched_tx("2.0.0", m2_text, s2_text, e2_bytes),
        ]))));

        let default_ctx = ContextId::default();
        let beta = ContextId::new("ctx-beta").expect("ctx-beta");
        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            sw_extensions::RuntimeConfig::default(),
            allow_policy(&["default", "ctx-beta"]),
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

        // 1. Start v1 in `default` and upgrade `default` to v2 (triggers `clean_flat_root`,
        //    deleting `<bundle>/r7-tx-pack` and `<bundle>/manifest.json` while keeping `sha256-<v1>`).
        let start_v1 = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "coexist-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        let up_v2 = submit_and_settle(
            daemon,
            person,
            "coexist-up-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx,
        )
        .await;
        assert_eq!(up_v2.record.state.as_str(), "succeeded");
        assert!(
            !bundle_dir.join(TX_BUNDLE).exists() && !bundle_dir.join(installed::MANIFEST).exists(),
            "clean_flat_root must remove legacy flat v1 files"
        );
        assert!(
            prefixed_dir.join(TX_BUNDLE).is_file(),
            "<bundle>/sha256-<v1> must survive clean_flat_root"
        );

        // 2. Start pinned `digest: v1` in `ctx-beta`: MUST start cleanly from `<bundle>/sha256-<v1>`!
        let start_v1_beta = submit_and_settle(
            daemon,
            daemon_principal,
            "coexist-start-v1-beta",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE, "digest": v1_digest}),
            beta,
        )
        .await;
        assert_eq!(
            start_v1_beta.record.state.as_str(),
            "succeeded",
            "pinned v1 must start from surviving <bundle>/sha256-<v1> after flat root cleanup: {:?}",
            start_v1_beta.record.result
        );
        let pinned_mod = &start_v1_beta.record.result.as_ref().expect("res").output["module"];
        assert_eq!(pinned_mod["version"], json!("1.0.0"));
        assert_eq!(pinned_mod["digest"], json!(v1_digest));

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}
