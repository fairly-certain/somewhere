//! Wave-3 Slice W3-R16 acceptance gates for `daemon/extensions/`:
//!   1. Absolute `.current` symlink pointing to active `<v1_hex>/` (with valid nested asset subdir)
//!      while `.<v1_hex>.old` lacks `manifest.json` keeps `<v1_hex>/` intact and removes `.old`.
//!   2. Bundle with executable named `worker.upgrade.tmp` upgrades `v1 -> v2`, preserves
//!      `worker.upgrade.tmp` in `.previous`, drops unverified `signer` when `bundle_sig` is absent
//!      on a `Trusted` upgrade, and rolls back `v2 -> v1` cleanly.
//!   3. Standalone dangling `conformance.sig` symlink (when `conformance: None`), dangling symlink
//!      inside a subdirectory, and `class.json` with mismatched `generation` or invalid
//!      authoritative `Chain` all trigger restoration from intact `.<v1_hex>.old`.

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use serde_json::json;
use sw_extensions::class::{self, CHAIN_HEAD, CLASS, CONFORMANCE, Recorded};
use sw_extensions::installed;
use sw_extensions::signature::CONFORMANCE_SIGNATURE;
use sw_extensions::upgrade::BundleFetcher;
use sw_kernel::{ContextId, Principal, ProviderClass};

use super::r7_gates::{QueueFetcher, TX_BUNDLE, TX_PING_CAP, build_tx_bundle_parts};
use super::r12_gates::{fetched_tx, register_upgrade, write_tx_dir};
use crate::{allow_policy, sha256_hex, start_stock_daemon_with_runtime, submit_and_settle};

// ---------------------------------------------------------------------------
// Gate 1: Absolute `.current` symlink + manifest-less `.<digest>.old` + nested subdir walk
// ---------------------------------------------------------------------------

pub(crate) fn run_abs_current_symlink_and_manifestless_old_recovery_gate() {
    let tmp = tempfile::tempdir().expect("tmp");
    let self_exe = std::env::current_exe().expect("self exe");
    let (m1_dig, m1_text, s1_text, e1_bytes) =
        build_tx_bundle_parts("1.0.0", "v1-r16-abs-view", None, &self_exe);
    let e1_sha = sha256_hex(&e1_bytes);
    let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
    let v1_hex = installed::digest_dir_name(&gen1);

    // Sub-case A: Absolute `.current` symlink -> active `<v1_hex>/` (with valid nested subdir)
    // while `.<v1_hex>.old` lacks `manifest.json`.
    let root_a = tmp.path().join("abs-a");
    let bdir_a = root_a.join(TX_BUNDLE);
    let gen1_a = bdir_a.join(&v1_hex);
    let old_a = bdir_a.join(format!(".{v1_hex}.old"));
    write_tx_dir(&gen1_a, &m1_text, &s1_text, &e1_bytes, &e1_sha);
    std::fs::create_dir_all(gen1_a.join("assets")).expect("mkdir assets");
    std::fs::write(gen1_a.join("assets/helper.txt"), b"ok-asset").expect("write asset");
    std::fs::create_dir_all(&old_a).expect("mkdir manifestless old");
    std::fs::write(old_a.join("damaged.txt"), b"damaged").expect("write damaged");
    let abs_gen1_a = std::fs::canonicalize(&gen1_a).expect("canon gen1_a");
    std::os::unix::fs::symlink(&abs_gen1_a, bdir_a.join(installed::CURRENT))
        .expect("abs symlink .current");

    let loaded_a = installed::load_from_roots(&[root_a.as_path()], &Default::default());
    assert!(
        !old_a.exists(),
        "manifest-less .<v1>.old must be removed when active <v1> is intact"
    );
    assert_eq!(
        installed::read(&gen1_a)
            .expect("active v1 intact")
            .generation,
        gen1
    );
    assert_eq!(
        std::fs::read(gen1_a.join("assets/helper.txt")).expect("nested asset preserved"),
        b"ok-asset"
    );
    assert_eq!(loaded_a.current.get(TX_BUNDLE), Some(&gen1));

    // Sub-case B: Non-active intact `<v1_hex>/` (`.current == v2_hex`) while `.<v1_hex>.old`
    // lacks `manifest.json` -> must keep intact `<v1_hex>/` and remove damaged `.old`!
    let (m2_dig, m2_text, s2_text, e2_bytes) =
        build_tx_bundle_parts("2.0.0", "v2-r16-abs-view", None, &self_exe);
    let e2_sha = sha256_hex(&e2_bytes);
    let gen2 = installed::generation(&m2_dig.parse().expect("digest"), &e2_sha).expect("gen2");
    let v2_hex = installed::digest_dir_name(&gen2);

    let root_b = tmp.path().join("abs-b");
    let bdir_b = root_b.join(TX_BUNDLE);
    let gen1_b = bdir_b.join(&v1_hex);
    let gen2_b = bdir_b.join(&v2_hex);
    let old_b = bdir_b.join(format!(".{v1_hex}.old"));
    write_tx_dir(&gen1_b, &m1_text, &s1_text, &e1_bytes, &e1_sha);
    write_tx_dir(&gen2_b, &m2_text, &s2_text, &e2_bytes, &e2_sha);
    std::fs::create_dir_all(&old_b).expect("mkdir manifestless old_b");
    std::fs::write(bdir_b.join(installed::CURRENT), &v2_hex).expect("write .current v2");

    let _ = installed::load_from_roots(&[root_b.as_path()], &Default::default());
    assert!(!old_b.exists(), "manifest-less .<v1>.old must be discarded");
    assert_eq!(
        installed::read(&gen1_b)
            .expect("intact v1 preserved")
            .generation,
        gen1
    );
}

// ---------------------------------------------------------------------------
// Gate 2: `worker.upgrade.tmp` executable survives `.previous` backup & rollback
// ---------------------------------------------------------------------------

pub(crate) fn run_upgrade_tmp_named_executable_backup_and_rollback_gate() {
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

        let exe_name = "worker.upgrade.tmp";
        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-r16-tmpexe-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        let gen1_dir = bundle_dir.join(&v1_hex);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let v1_exe = gen1_dir.join(exe_name);
        std::fs::write(&v1_exe, &e1_bytes).expect("e1");
        std::fs::set_permissions(&v1_exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            serde_json::to_string_pretty(&json!({
                "executable": exe_name,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            }))
            .expect("install"),
        )
        .expect("write install");
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");

        let (m2_dig, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-r16-tmpexe-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let gen2 = installed::generation(&m2_dig.parse().expect("digest"), &e2_sha).expect("gen2");
        let v2_hex = installed::digest_dir_name(&gen2);
        let mut v2_fetch = fetched_tx("2.0.0", m2_text, s2_text, e2_bytes);
        // Set `signer` without `bundle_sig` on a `Trusted` upgrade: must NOT persist an unverified
        // `signer` into `install.json` without `bundle.sig`.
        v2_fetch.signer = Some("unverified-no-sig@example".into());
        let fetcher: Arc<dyn BundleFetcher> =
            Arc::new(QueueFetcher(Mutex::new(VecDeque::from([v2_fetch]))));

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
            "r16-2-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        // Upgrade `v1 (worker.upgrade.tmp)` -> `v2`: MUST preserve `worker.upgrade.tmp` in `.previous`!
        let up_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "r16-2-up-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            up_v2.record.state.as_str(),
            "succeeded",
            "upgrade from worker.upgrade.tmp must succeed: {:?}",
            up_v2.record.result
        );
        let v2_inst = installed::read(&bundle_dir.join(&v2_hex)).expect("read v2");
        assert_eq!(
            v2_inst.signer.as_deref(),
            Some("test-publisher@example"),
            "spoofed unverified signer must never be persisted; only verified bundle.sig signer counts"
        );
        let previous_dir = bundle_dir.join(".previous");
        assert!(
            previous_dir.join(exe_name).is_file(),
            ".previous backup must preserve declared executable named worker.upgrade.tmp"
        );
        let prev_inst = installed::read(&previous_dir).expect("read .previous");
        assert_eq!(prev_inst.generation, gen1);
        assert_eq!(
            prev_inst.executable.file_name().and_then(|n| n.to_str()),
            Some(exe_name)
        );

        // Rollback `v2` -> `v1 (worker.upgrade.tmp)` and verify restart works cleanly!
        let rb = submit_and_settle(
            daemon,
            person.clone(),
            "r16-2-rollback",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            rb.record.state.as_str(),
            "succeeded",
            "rollback to worker.upgrade.tmp must succeed: {:?}",
            rb.record.result
        );

        let stop = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "r16-2-stop",
            sw_kernel::bundle::STOP,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(stop.record.state.as_str(), "succeeded");

        let restart = submit_and_settle(
            daemon,
            daemon_principal,
            "r16-2-restart",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            restart.record.state.as_str(),
            "succeeded",
            "restarting rolled-back worker.upgrade.tmp must succeed: {:?}",
            restart.record.result
        );

        let ping = submit_and_settle(
            daemon,
            person,
            "r16-2-ping",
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
// Gate 3: Dangling `conformance.sig` symlink, nested symlink & invalid `class.json` recovery
// ---------------------------------------------------------------------------

pub(crate) fn run_dangling_conformance_sig_and_mismatched_class_recovery_gate() {
    let tmp = tempfile::tempdir().expect("tmp");
    let self_exe = std::env::current_exe().expect("self exe");
    let (m1_dig, m1_text, s1_text, e1_bytes) =
        build_tx_bundle_parts("1.0.0", "v1-r16-intact-view", None, &self_exe);
    let e1_sha = sha256_hex(&e1_bytes);
    let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
    let v1_hex = installed::digest_dir_name(&gen1);

    let write_auth_class = |dir: &std::path::Path, generation: &str, chain: Vec<String>| {
        let rec = Recorded {
            class: "authoritative".into(),
            generation: generation.into(),
            chain,
            report: None,
            operation: "op-r16".into(),
        };
        std::fs::write(
            dir.join(CLASS),
            serde_json::to_string_pretty(&rec).expect("class json"),
        )
        .expect("write class.json");
    };

    // Case A: `.current == v1_hex`, `conformance: None`, dangling `conformance.sig` symlink ->
    // MUST reject `<v1_hex>/` and restore clean `.<v1_hex>.old`!
    let root_a = tmp.path().join("case-a");
    let bdir_a = root_a.join(TX_BUNDLE);
    let dest_a = bdir_a.join(&v1_hex);
    let old_a = bdir_a.join(format!(".{v1_hex}.old"));
    write_tx_dir(&old_a, &m1_text, &s1_text, &e1_bytes, &e1_sha);
    write_tx_dir(&dest_a, &m1_text, &s1_text, &e1_bytes, &e1_sha);
    std::os::unix::fs::symlink(
        tmp.path().join("does-not-exist.sig"),
        dest_a.join(CONFORMANCE_SIGNATURE),
    )
    .expect("dangling conformance.sig symlink");
    std::fs::write(bdir_a.join(installed::CURRENT), &v1_hex).expect("write .current");

    let _ = installed::load_from_roots(&[root_a.as_path()], &Default::default());
    assert!(!old_a.exists());
    assert!(
        std::fs::symlink_metadata(dest_a.join(CONFORMANCE_SIGNATURE)).is_err(),
        "dangling conformance.sig symlink must trigger restore from clean .<v1>.old"
    );

    // Case B: dangling symlink inside a nested subdirectory triggers restore from clean `.old`.
    let root_b = tmp.path().join("case-b");
    let bdir_b = root_b.join(TX_BUNDLE);
    let dest_b = bdir_b.join(&v1_hex);
    let old_b = bdir_b.join(format!(".{v1_hex}.old"));
    write_tx_dir(&old_b, &m1_text, &s1_text, &e1_bytes, &e1_sha);
    write_tx_dir(&dest_b, &m1_text, &s1_text, &e1_bytes, &e1_sha);
    std::fs::create_dir_all(dest_b.join("assets")).expect("mkdir assets");
    std::os::unix::fs::symlink(
        tmp.path().join("missing-nested"),
        dest_b.join("assets/bad-link"),
    )
    .expect("dangling nested symlink");
    std::fs::write(bdir_b.join(installed::CURRENT), &v1_hex).expect("write .current");

    let _ = installed::load_from_roots(&[root_b.as_path()], &Default::default());
    assert!(!old_b.exists());
    assert!(
        !dest_b.join("assets").exists(),
        "dangling nested symlink must trigger restore from clean .<v1>.old"
    );

    // Case C: `class.json` has mismatched `generation`, while `.old` holds valid Authoritative class.
    let root_c = tmp.path().join("case-c");
    let bdir_c = root_c.join(TX_BUNDLE);
    let dest_c = bdir_c.join(&v1_hex);
    let old_c = bdir_c.join(format!(".{v1_hex}.old"));
    write_tx_dir(&old_c, &m1_text, &s1_text, &e1_bytes, &e1_sha);
    write_auth_class(&old_c, &gen1.to_string(), vec![CHAIN_HEAD.into()]);
    write_tx_dir(&dest_c, &m1_text, &s1_text, &e1_bytes, &e1_sha);
    write_auth_class(
        &dest_c,
        &format!("sha256:{}", "0".repeat(64)),
        vec![CHAIN_HEAD.into()],
    );
    std::fs::write(bdir_c.join(installed::CURRENT), &v1_hex).expect("write .current");

    let _ = installed::load_from_roots(&[root_c.as_path()], &Default::default());
    assert!(!old_c.exists());
    assert!(
        matches!(
            class::class_of(&dest_c, &gen1.to_string()).0,
            ProviderClass::Authoritative { .. }
        ),
        "mismatched class.json generation must restore authoritative .<v1>.old"
    );

    // Case D: `class.json` has invalid empty authoritative `chain`, while `.old` is valid.
    let root_d = tmp.path().join("case-d");
    let bdir_d = root_d.join(TX_BUNDLE);
    let dest_d = bdir_d.join(&v1_hex);
    let old_d = bdir_d.join(format!(".{v1_hex}.old"));
    write_tx_dir(&old_d, &m1_text, &s1_text, &e1_bytes, &e1_sha);
    write_auth_class(&old_d, &gen1.to_string(), vec![CHAIN_HEAD.into()]);
    write_tx_dir(&dest_d, &m1_text, &s1_text, &e1_bytes, &e1_sha);
    write_auth_class(&dest_d, &gen1.to_string(), Vec::new());
    std::fs::write(bdir_d.join(installed::CURRENT), &v1_hex).expect("write .current");

    let _ = installed::load_from_roots(&[root_d.as_path()], &Default::default());
    assert!(!old_d.exists());
    assert!(
        matches!(
            class::class_of(&dest_d, &gen1.to_string()).0,
            ProviderClass::Authoritative { .. }
        ),
        "invalid empty authoritative chain must restore authoritative .<v1>.old"
    );

    // Case E: Active `<v1_hex>/` has valid recorded `conformance` digest and `conformance.json`,
    // but `conformance.sig/` was replaced by an empty directory while `.<v1_hex>.old` holds the
    // valid regular `conformance.sig` file -> MUST reject `<v1_hex>/` and restore `.<v1_hex>.old`!
    let root_e = tmp.path().join("case-e");
    let bdir_e = root_e.join(TX_BUNDLE);
    let dest_e = bdir_e.join(&v1_hex);
    let old_e = bdir_e.join(format!(".{v1_hex}.old"));
    let conf_body = r#"{"passed":true,"suite":"w3-r17"}"#;
    let conf_digest = format!("sha256:{}", sha256_hex(conf_body.as_bytes()));
    let write_with_conformance = |dir: &std::path::Path| {
        write_tx_dir(dir, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(dir.join(CONFORMANCE), conf_body).expect("write conformance.json");
        std::fs::write(
            dir.join(installed::INSTALL),
            serde_json::to_string_pretty(&json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted",
                "conformance": conf_digest
            }))
            .expect("install json"),
        )
        .expect("write install.json");
    };
    write_with_conformance(&old_e);
    std::fs::write(old_e.join(CONFORMANCE_SIGNATURE), b"valid-conformance-sig")
        .expect("write old conformance.sig");
    write_with_conformance(&dest_e);
    std::fs::create_dir_all(dest_e.join(CONFORMANCE_SIGNATURE))
        .expect("mkdir empty conformance.sig/");
    std::fs::write(bdir_e.join(installed::CURRENT), &v1_hex).expect("write .current");

    let _ = installed::load_from_roots(&[root_e.as_path()], &Default::default());
    assert!(!old_e.exists());
    let restored_sig_meta =
        std::fs::symlink_metadata(dest_e.join(CONFORMANCE_SIGNATURE)).expect("stat restored sig");
    assert!(
        restored_sig_meta.is_file() && !restored_sig_meta.file_type().is_symlink(),
        "empty conformance.sig/ dir must be replaced by regular file from .<v1>.old"
    );
    assert_eq!(
        std::fs::read(dest_e.join(CONFORMANCE_SIGNATURE)).expect("read restored conformance.sig"),
        b"valid-conformance-sig"
    );
}
