//! Permanent Wave-3 Slice W3-D gates on a stock daemon (`Composer` + `sw_extensions::register`,
//! zero compiled-in org or LLM code):
//!   1. Zero-LLM Synthetic Slow-Path Observer Gate (`w3_slice_d::observer`)
//!   2. Stock-Daemon Out-of-Tree Org Fixture Pack Gate (`w3_slice_d::acme_pack`)
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-test-files holds them to the time rule"
)]

mod w3_slice_d;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{Clock, SystemClock};
use sw_core::{Composer, DriverConfig, Open, Started, driver};
use sw_extensions::confine::Confine;
use sw_extensions::{Extensions, RuntimeConfig, Settings};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ContextId, Intent, IntentKey, KernelConfig, OperationId,
    Principal, RngIds, Submitted,
};

pub(crate) fn auto_sign_fetcher(
    config_dir: PathBuf,
    inner: Arc<dyn sw_extensions::upgrade::BundleFetcher>,
) -> Arc<dyn sw_extensions::upgrade::BundleFetcher> {
    #[derive(Debug)]
    struct AutoSign {
        config_dir: PathBuf,
        inner: Arc<dyn sw_extensions::upgrade::BundleFetcher>,
    }
    impl sw_extensions::upgrade::BundleFetcher for AutoSign {
        fn fetch<'a>(
            &'a self,
            request: &'a sw_extensions::upgrade::FetchRequest,
        ) -> sw_kernel::EffectFuture<
            'a,
            Result<sw_extensions::upgrade::FetchedBundle, sw_extensions::upgrade::FetchError>,
        > {
            let fut = self.inner.fetch(request);
            let cfg = self.config_dir.clone();
            Box::pin(async move {
                let mut fetched = fut.await?;
                sign_fetched_if_unsigned(&cfg, &mut fetched);
                Ok(fetched)
            })
        }
    }
    Arc::new(AutoSign { config_dir, inner })
}

pub(crate) fn sign_fetched_if_unsigned(
    config_dir: &Path,
    fetched: &mut sw_extensions::upgrade::FetchedBundle,
) {
    if fetched.bundle_sig.is_some() {
        return;
    }
    static KEY: std::sync::OnceLock<(tempfile::TempDir, PathBuf, String)> =
        std::sync::OnceLock::new();
    let (_, priv_key, pub_key) = KEY.get_or_init(|| {
        let dir = tempfile::Builder::new()
            .prefix("sw-w3d-key-")
            .tempdir_in("/tmp")
            .expect("key tempdir");
        let priv_key = dir.path().join("key");
        let out = std::process::Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "w3d-pub",
                "-f",
                priv_key.to_str().expect("utf8"),
            ])
            .output()
            .expect("ssh-keygen");
        assert!(out.status.success(), "ssh-keygen: {out:?}");
        let pub_key = std::fs::read_to_string(dir.path().join("key.pub")).expect("pub");
        (dir, priv_key, pub_key)
    });
    let signer = "test-publisher@example";
    let signers_path = sw_extensions::signature::signers_path(config_dir);
    let _ = std::fs::create_dir_all(config_dir);
    let line = format!(
        "{signer} namespaces=\"{}\" {pub_key}",
        sw_extensions::signature::NAMESPACE
    );
    let existing = std::fs::read_to_string(&signers_path).unwrap_or_default();
    if !existing.contains(pub_key.trim()) {
        let _ = std::fs::write(&signers_path, format!("{existing}{line}"));
    }
    let Ok(schemas) = serde_json::from_str::<BTreeMap<String, Value>>(&fetched.schemas_json) else {
        return;
    };
    let Ok(manifest) = sw_extensions::manifest::Manifest::read(&fetched.manifest_json, &schemas)
    else {
        return;
    };
    let Ok(schemas_dig) = sw_extensions::signature::schemas_digest(&fetched.schemas_json) else {
        return;
    };
    let plat = sw_extensions::manifest::platform();
    let Ok(stmt) = sw_extensions::signature::Statement {
        bundle: manifest.id(),
        version: &manifest.manifest.version,
        platform: &plat,
        manifest: manifest.digest.to_string(),
        schemas: schemas_dig,
        executable_sha256: &fetched.executable_sha256,
    }
    .text() else {
        return;
    };
    let work = tempfile::Builder::new()
        .prefix("sw-w3d-sign-")
        .tempdir_in("/tmp")
        .expect("sign tmp");
    let stmt_path = work.path().join("stmt");
    std::fs::write(&stmt_path, stmt).expect("write stmt");
    let out = std::process::Command::new("ssh-keygen")
        .args([
            "-q",
            "-Y",
            "sign",
            "-f",
            priv_key.to_str().expect("utf8"),
            "-n",
            sw_extensions::signature::NAMESPACE,
            stmt_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("ssh-keygen sign");
    assert!(out.status.success(), "ssh-keygen sign: {out:?}");
    let sig = std::fs::read_to_string(work.path().join("stmt.sig")).expect("read sig");
    fetched.bundle_sig = Some(sig);
    fetched.signer = Some(signer.to_owned());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--w3d-observer") {
        std::process::exit(w3_slice_d::observer::run_subprocess(&args[2..]));
    }
    if args.get(1).map(String::as_str) == Some("--w3d-acme") {
        std::process::exit(w3_slice_d::acme_pack::run_subprocess(&args[2..]));
    }
    if args.get(1).map(String::as_str) == Some("--w3d-real-observer") {
        std::process::exit(w3_slice_d::r7_gates::run_real_observer_subprocess(
            &args[2..],
        ));
    }
    if args.get(1).map(String::as_str) == Some("--w3d-tx") {
        std::process::exit(w3_slice_d::r7_gates::run_tx_subprocess(&args[2..]));
    }
    if args.get(1).map(String::as_str) == Some("--w3d-reload-code") {
        std::process::exit(w3_slice_d::r7_gates::run_reload_code_subprocess(&args[2..]));
    }

    let tests: &[(&str, fn())] = &[
        (
            "zero_llm_synthetic_observer_watermark_and_dedup",
            w3_slice_d::observer::run_gate,
        ),
        (
            "background_callback_cannot_escalate_to_daemon_ops",
            w3_slice_d::observer::run_privilege_boundary_gate,
        ),
        (
            "out_of_tree_acme_pack_end_to_end_stock_daemon",
            w3_slice_d::acme_pack::run_gate,
        ),
        (
            "real_host_observer_discovers_failed_operation_notes_and_acks_with_context_isolation",
            w3_slice_d::r7_gates::run_real_observer_gate,
        ),
        (
            "transactional_upgrade_rollback_restores_views_current_and_serving_process",
            w3_slice_d::r7_gates::run_transactional_upgrade_rollback_gate,
        ),
        (
            "reloaded_generation_attaches_role_session_after_stop_reinstall_start",
            w3_slice_d::r7_gates::run_reloaded_role_session_gate,
        ),
        (
            "real_shipped_doctor_ts_bundle_notes_real_rust_daemon_fault_and_stops_cleanly",
            w3_slice_d::r7_gates::run_real_shipped_doctor_ts_gate,
        ),
        (
            "symlink_current_pointer_preserved_on_upgrade_rollback",
            w3_slice_d::r7_gates::run_symlink_current_rollback_gate,
        ),
        (
            "rollback_failure_preserves_previous_backup_for_retry",
            w3_slice_d::r7_gates::run_rollback_preserves_previous_gate,
        ),
        (
            "sibling_digest_reinstall_updates_unpinned_start_and_keeps_pinned_v1",
            w3_slice_d::r7_gates::run_sibling_digest_reinstall_gate,
        ),
        (
            "unreadable_current_pointer_aborts_upgrade_without_unlinking",
            w3_slice_d::r7_gates::run_unreadable_current_pointer_gate,
        ),
        (
            "failed_upgrade_preserves_existing_previous_backup",
            w3_slice_d::r7_gates::run_failed_upgrade_preserves_previous_gate,
        ),
        (
            "isolation_change_reload_recomputes_process_key_and_context_settings",
            w3_slice_d::r7_gates::run_isolation_change_reload_gate,
        ),
        (
            "nested_generations_dir_reinstall_and_pinned_v1",
            w3_slice_d::r7_gates::run_nested_generations_reinstall_gate,
        ),
        (
            "nested_generations_upgrade_preserves_pinned_v1_across_contexts",
            w3_slice_d::r7_gates::run_nested_generations_upgrade_preserves_pinned_v1_gate,
        ),
        (
            "failed_upgrade_onto_preexisting_v1_preserves_v1_dir",
            w3_slice_d::r7_gates::run_failed_upgrade_onto_preexisting_v1_preserves_v1_dir_gate,
        ),
        (
            "interrupted_previous_rotation_recovers_on_rollback",
            w3_slice_d::r7_gates::run_interrupted_previous_rotation_recovers_on_rollback_gate,
        ),
        (
            "sha256_prefixed_generation_dir_retained_across_upgrade",
            w3_slice_d::r7_gates::run_sha256_prefixed_generation_dir_retained_across_upgrade_gate,
        ),
        (
            "mid_rotation_crash_v2_prev_v1_recovers_v1_not_v2",
            w3_slice_d::r12_gates::run_mid_rotation_crash_recovers_v1_gate,
        ),
        (
            "failed_current_publish_undoes_candidate_claims",
            w3_slice_d::r12_gates::run_failed_current_publish_undoes_candidate_claims_gate,
        ),
        (
            "reuse_verified_generation_in_place_and_startup_stash_recovery",
            w3_slice_d::r12_gates::run_reuse_verified_generation_and_startup_recovery_gate,
        ),
        (
            "coexisting_flat_v1_and_sha256_prefixed_v1_survives_upgrade_to_v2",
            w3_slice_d::r12_gates::run_coexisting_flat_and_prefixed_v1_survives_upgrade_gate,
        ),
        (
            "regular_file_previous_recovery_and_same_gen_reapply_preserves_previous",
            w3_slice_d::r13_gates::run_regular_file_previous_and_same_gen_reapply_gate,
        ),
        (
            "failed_current_publish_preserves_preexisting_claim_and_undoes_only_new",
            w3_slice_d::r13_gates::run_failed_current_preserves_preexisting_claims_gate,
        ),
        (
            "corrupted_existing_generation_executable_is_repaired_via_replaced_stashed",
            w3_slice_d::r13_gates::run_corrupted_existing_executable_repaired_gate,
        ),
        (
            "reinstall_signed_v1_updates_trust_in_place_and_rolls_back_on_current_failure",
            w3_slice_d::r13_gates::run_reinstall_signed_trust_update_and_rollback_gate,
        ),
        (
            "nested_boot_orphan_cleanup_and_untrusted_to_trusted_conformance_sync",
            w3_slice_d::r13_gates::run_nested_boot_orphan_cleanup_and_untrusted_to_trusted_sync_gate,
        ),
        (
            "same_gen_renamed_executable_swaps_atomically_and_preserves_inode",
            w3_slice_d::r14_gates::run_same_gen_renamed_executable_hardlink_gate,
        ),
        (
            "symlink_and_unreadable_bundle_sig_preserved_intact_on_upgrade_rollback",
            w3_slice_d::r14_gates::run_symlink_and_unreadable_sig_preserved_on_rollback_gate,
        ),
        (
            "atomic_metadata_swap_and_current_aware_generation_crash_recovery",
            w3_slice_d::r14_gates::run_atomic_metadata_swap_and_crash_recovery_gate,
        ),
        (
            "dot_prefixed_executable_upgrade_backup_and_rollback",
            w3_slice_d::r15_gates::run_dot_prefixed_executable_upgrade_backup_and_rollback_gate,
        ),
        (
            "absent_target_unconditionally_restores_damaged_stashed_old",
            w3_slice_d::r15_gates::run_absent_target_unconditionally_restores_damaged_stashed_old_gate,
        ),
        (
            "current_generation_damaged_metadata_restores_stashed_old",
            w3_slice_d::r15_gates::run_current_generation_damaged_metadata_restores_stashed_old_gate,
        ),
        (
            "abs_current_symlink_and_manifestless_old_recovery",
            w3_slice_d::r16_gates::run_abs_current_symlink_and_manifestless_old_recovery_gate,
        ),
        (
            "upgrade_tmp_named_executable_backup_and_rollback",
            w3_slice_d::r16_gates::run_upgrade_tmp_named_executable_backup_and_rollback_gate,
        ),
        (
            "dangling_conformance_sig_and_mismatched_class_recovery",
            w3_slice_d::r16_gates::run_dangling_conformance_sig_and_mismatched_class_recovery_gate,
        ),
    ];

    if args.iter().any(|a| a == "--list") {
        if args.iter().any(|a| a == "--ignored") {
            return;
        }
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        for (name, _) in tests {
            let _ = writeln!(out, "{name}: test");
        }
        return;
    }

    let exact = args.iter().any(|a| a == "--exact");
    let filter = args[1..]
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str);

    let mut ran = 0usize;
    for (name, test_fn) in tests {
        if let Some(f) = filter {
            let matched = if exact { *name == f } else { name.contains(f) };
            if !matched {
                continue;
            }
        }
        eprintln!("running {name} ...");
        test_fn();
        eprintln!("test {name} ... ok");
        ran += 1;
    }
    assert!(
        ran > 0,
        "no w3_slice_d_gates tests matched filter {filter:?}"
    );
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn kill_group(group: u32) {
    if group <= 1 {
        return;
    }
    let _ = std::process::Command::new("kill")
        .args(["-KILL", "--", &format!("-{group}")])
        .status();
}

pub(crate) fn write_wrapper(path: &Path, self_exe: &Path, args: &[&str]) -> Vec<u8> {
    let joined = args
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    let script = format!("#!/bin/sh\nexec '{}' {joined}\n", self_exe.display());
    std::fs::write(path, script.as_bytes()).expect("write wrapper");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod wrapper");
    script.into_bytes()
}

pub(crate) fn allow_policy(contexts: &[&str]) -> Policy {
    let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {principal: '*', action: '*'}, effect: allow}\n";
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse("policy.yaml", user_yaml).expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            contexts
                .iter()
                .flat_map(|ctx| {
                    ["*@*", "agent:bundle/*"]
                        .into_iter()
                        .map(move |principal| SavedPattern {
                            scope: LayerName::User,
                            principal: principal.into(),
                            action: "*".into(),
                            resources: vec!["*".into()],
                            context: ctx.parse().expect("ctx"),
                        })
                })
                .collect(),
        )
        .expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

pub(crate) fn default_only_policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("shipped")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

pub(crate) struct StockDaemon {
    pub(crate) started: Started,
    pub(crate) ext: Extensions,
    pub(crate) daemon_socket: PathBuf,
    pub(crate) _listener: tokio::net::UnixListener,
}

pub(crate) async fn start_stock_daemon(
    root: &Path,
    installed_dir: &Path,
    contexts: &[&str],
    extra_capabilities: Vec<CapabilityDecl>,
    extra_register: impl FnOnce(
        &mut Composer,
        &Extensions,
        &Path,
        &Path,
        &Path,
        Confine,
        Arc<dyn Clock>,
    ),
) -> StockDaemon {
    start_stock_daemon_with_runtime(
        root,
        installed_dir,
        RuntimeConfig::default(),
        allow_policy(contexts),
        extra_capabilities,
        extra_register,
    )
    .await
}

pub(crate) async fn start_stock_daemon_with_runtime(
    root: &Path,
    installed_dir: &Path,
    runtime: RuntimeConfig,
    policy: Policy,
    extra_capabilities: Vec<CapabilityDecl>,
    extra_register: impl FnOnce(
        &mut Composer,
        &Extensions,
        &Path,
        &Path,
        &Path,
        Confine,
        Arc<dyn Clock>,
    ),
) -> StockDaemon {
    start_stock_daemon_with_claims(
        root,
        installed_dir,
        runtime,
        policy,
        None,
        extra_capabilities,
        extra_register,
    )
    .await
}

pub(crate) async fn start_stock_daemon_with_claims(
    root: &Path,
    installed_dir: &Path,
    runtime: RuntimeConfig,
    policy: Policy,
    claim_types: Option<sw_claims::ClaimTypeRegistry>,
    extra_capabilities: Vec<CapabilityDecl>,
    extra_register: impl FnOnce(
        &mut Composer,
        &Extensions,
        &Path,
        &Path,
        &Path,
        Confine,
        Arc<dyn Clock>,
    ),
) -> StockDaemon {
    let state_dir = root.join("state");
    let work_dir = state_dir.join("work");
    let config_dir = root.join("config");
    let sock_dir = root.join("sock");
    for d in [&state_dir, &work_dir, &config_dir, &sock_dir] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    let daemon_socket = sock_dir.join("sw-api.sock");
    let _ = std::fs::remove_file(&daemon_socket);
    let listener = tokio::net::UnixListener::bind(&daemon_socket).expect("bind dummy daemon sock");
    let confine = Confine {
        state: state_dir.clone(),
        socket: daemon_socket.clone(),
        config: config_dir.clone(),
        runtime: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        sockets: Vec::new(),
    };

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let reading = clock.clone();
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    for decl in extra_capabilities {
        composer.adapter("synth");
        composer.capability(decl);
    }

    let ext = sw_extensions::register_with_runtime(
        &mut composer,
        Settings {
            installed: installed_dir.to_path_buf(),
            compiled: Vec::new(),
            work: work_dir.clone(),
            now: Arc::new(move || reading.now()),
            kill_group: Arc::new(kill_group),
            brokering: None,
            confine: confine.clone(),
            providers: Default::default(),
            ceilings: Default::default(),
            claim_types,
        },
        runtime,
    )
    .expect("register extensions")
    .expect("some extensions");

    extra_register(
        &mut composer,
        &ext,
        installed_dir,
        &config_dir,
        &work_dir,
        confine,
        clock.clone(),
    );

    let composition = composer.compose(1).expect("compose");
    let store_path = state_dir.join("swd.db");
    let started = driver::open(
        &composition,
        Open {
            path: &store_path,
            policy,
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "w3-slice-d").expect("builtin"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::from_system()),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open stock daemon");

    StockDaemon {
        started,
        ext,
        daemon_socket,
        _listener: listener,
    }
}

pub(crate) async fn submit_and_settle(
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
        context,
    };
    let op: OperationId = match daemon.submit(intent).await.expect("submit") {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("unexpected submit for {key} ({capability}): {other:?}"),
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

pub(crate) fn schema_doc(val: Value) -> (String, Value) {
    let text = serde_json::to_string(&val).expect("schema json");
    let digest = sw_digest::digest::<sw_digest::Schema>(&text)
        .expect("schema digest")
        .to_string();
    (digest, val)
}

pub(crate) fn obj_schema() -> (String, Value) {
    schema_doc(json!({"type": "object"}))
}
