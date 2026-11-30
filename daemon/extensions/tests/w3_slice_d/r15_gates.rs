//! Wave-3 Slice W3-R15 acceptance gates for `daemon/extensions/`:
//!   1. Dot-prefixed executable names (e.g. `.worker`) survive staging, hard-linked `.tmp`
//!      preparation, `Unchanged` fast-path, `.previous` backup on upgrade, and rollback.
//!   2. When `<stem>` is absent at recovery, `.<stem>.old` is restored unconditionally even if it
//!      is a damaged directory missing `manifest.json` (or a regular file).
//!   3. When `.current == stem` and both `<stem>` and `.<stem>.old` exist, `.<stem>.old` is only
//!      discarded if `generation_dir_intact(&dest)` passes (missing/`0o000` `bundle.sig`, mismatched
//!      `conformance.json`, or invalid `class.json` restores `.<stem>.old` instead of deleting it).

use std::collections::VecDeque;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::{Arc, Mutex};

use serde_json::json;
use sw_extensions::class::{CLASS, CONFORMANCE};
use sw_extensions::installed;
use sw_extensions::signature;
use sw_extensions::upgrade::BundleFetcher;
use sw_kernel::{ContextId, Principal};

use super::r7_gates::{QueueFetcher, TX_BUNDLE, TX_PING_CAP, build_tx_bundle_parts};
use super::r12_gates::{fetched_tx, register_upgrade, write_tx_dir};
use super::r13_gates::build_signed_python_tx_bundle;
use crate::{allow_policy, sha256_hex, start_stock_daemon_with_runtime, submit_and_settle};

// ---------------------------------------------------------------------------
// Gate 1: Dot-prefixed executable (`.worker`) rename, hard-link, `.previous` backup & rollback
// ---------------------------------------------------------------------------

pub(crate) fn run_dot_prefixed_executable_upgrade_backup_and_rollback_gate() {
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
            build_tx_bundle_parts("1.0.0", "v1-r15-dot-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        let gen1_dir = bundle_dir.join(&v1_hex);
        write_tx_dir(&gen1_dir, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");

        let old_exe = gen1_dir.join(TX_BUNDLE);
        let dot_name = ".worker";
        let dot_exe = gen1_dir.join(dot_name);
        let original_exe_ino = std::fs::metadata(&old_exe).expect("stat old exe").ino();

        let mut dot_fetch = fetched_tx("1.0.0", m1_text, s1_text, e1_bytes);
        dot_fetch.executable_name = dot_name.into();
        let (_, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-r15-dot-view", None, &self_exe);
        let v2_fetch = fetched_tx("2.0.0", m2_text, s2_text, e2_bytes);

        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(VecDeque::from([
            dot_fetch.clone(),
            dot_fetch,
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
            daemon_principal.clone(),
            "r15-1-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        // 1. Rename executable `r7-tx-pack` -> `.worker` (same generation digest).
        let to_dot = submit_and_settle(
            daemon,
            person.clone(),
            "r15-1-rename-to-dot-worker",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "1.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            to_dot.record.state.as_str(),
            "succeeded",
            "reapplying with dot-prefixed executable `.worker` must succeed: {:?}",
            to_dot.record.result
        );
        let inst_dot = installed::read(&gen1_dir).expect("read .worker generation");
        assert_eq!(inst_dot.generation, gen1);
        assert_eq!(
            inst_dot.executable.file_name().and_then(|n| n.to_str()),
            Some(dot_name)
        );
        assert!(!old_exe.exists(), "old executable name must be removed");
        assert!(dot_exe.is_file(), ".worker executable must be present");
        assert_eq!(
            std::fs::metadata(&dot_exe).expect("stat .worker").ino(),
            original_exe_ino,
            "hard-link must preserve executable inode when renaming to .worker"
        );

        // 2. Identical reapply of `.worker` must hit `TargetDisposition::Unchanged` (same dir inode).
        let dir_ino_after_rename = std::fs::metadata(&gen1_dir).expect("stat gen1 dir").ino();
        let reapply_same_dot = submit_and_settle(
            daemon,
            person.clone(),
            "r15-1-reapply-same-dot-worker",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "1.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(reapply_same_dot.record.state.as_str(), "succeeded");
        assert_eq!(
            std::fs::metadata(&gen1_dir)
                .expect("stat gen1 dir unchanged")
                .ino(),
            dir_ino_after_rename,
            "identical .worker reapply must preserve directory inode via Unchanged"
        );

        // 3. Upgrade `v1 (.worker)` -> `v2` MUST preserve `.worker` inside `.previous`!
        let up_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "r15-1-up-v2",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(up_v2.record.state.as_str(), "succeeded");
        let previous_dir = bundle_dir.join(".previous");
        assert!(
            previous_dir.join(dot_name).is_file(),
            ".previous backup must preserve dot-prefixed executable .worker"
        );
        let prev_inst = installed::read(&previous_dir).expect("read .previous with .worker");
        assert_eq!(prev_inst.generation, gen1);
        assert_eq!(
            prev_inst.executable.file_name().and_then(|n| n.to_str()),
            Some(dot_name)
        );

        // 4. Rollback `v2` -> `v1 (.worker)` and verify stop + restart cleanly boots `.worker`!
        let rb = submit_and_settle(
            daemon,
            person.clone(),
            "r15-1-rollback-to-dot-worker",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            rb.record.state.as_str(),
            "succeeded",
            "rollback to .worker generation must succeed: {:?}",
            rb.record.result
        );

        let stop = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "r15-1-stop",
            sw_kernel::bundle::STOP,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(stop.record.state.as_str(), "succeeded");

        let restart = submit_and_settle(
            daemon,
            daemon_principal,
            "r15-1-restart",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            restart.record.state.as_str(),
            "succeeded",
            "restarting rolled-back .worker bundle must succeed: {:?}",
            restart.record.result
        );

        let ping = submit_and_settle(
            daemon,
            person,
            "r15-1-ping",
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
// Gate 2: Absent `<stem>` unconditionally restores damaged `.<stem>.old` (no manifest.json)
// ---------------------------------------------------------------------------

pub(crate) fn run_absent_target_unconditionally_restores_damaged_stashed_old_gate() {
    let tmp = tempfile::tempdir().expect("tmp");
    let bundle_dir = tmp.path().join("bundles").join(TX_BUNDLE);
    std::fs::create_dir_all(&bundle_dir).expect("mkdir bundle");

    let stem_dir = "a".repeat(64);
    let stashed_dir = bundle_dir.join(format!(".{stem_dir}.old"));
    let leftover_tmp = bundle_dir.join(format!(".{stem_dir}.tmp"));
    let target_dir = bundle_dir.join(&stem_dir);
    std::fs::create_dir_all(&stashed_dir).expect("mkdir stashed damaged dir");
    std::fs::write(stashed_dir.join("damaged-sentinel.txt"), b"preserve-me")
        .expect("write sentinel");
    std::fs::create_dir_all(&leftover_tmp).expect("mkdir leftover tmp");
    std::fs::write(bundle_dir.join(installed::CURRENT), &stem_dir).expect("write .current");
    assert!(!stashed_dir.join(installed::MANIFEST).exists());
    assert!(!target_dir.exists());

    // Also verify non-directory regular file stashed at `.<stem_file>.old` with `<stem_file>` absent.
    let stem_file = "b".repeat(64);
    let stashed_file = bundle_dir.join(format!(".{stem_file}.old"));
    let target_file = bundle_dir.join(&stem_file);
    std::fs::write(&stashed_file, b"stray-file-sentinel").expect("write stashed file");
    assert!(!target_file.exists());

    installed::recover_interrupted_generations(&bundle_dir);

    assert!(
        !leftover_tmp.exists(),
        "leftover .<digest>.tmp must be removed"
    );
    assert!(
        !stashed_dir.exists() && target_dir.is_dir(),
        "damaged .<stem>.old without manifest.json must be restored when <stem> is absent"
    );
    assert_eq!(
        std::fs::read(target_dir.join("damaged-sentinel.txt")).expect("read sentinel"),
        b"preserve-me"
    );
    assert!(
        !stashed_file.exists() && target_file.is_file(),
        "non-directory .<stem>.old must also be restored unconditionally when <stem> is absent"
    );
    assert_eq!(
        std::fs::read(&target_file).expect("read restored file"),
        b"stray-file-sentinel"
    );
}

// ---------------------------------------------------------------------------
// Gate 3: `.current == stem` checks full metadata integrity before discarding `.<stem>.old`
// ---------------------------------------------------------------------------

pub(crate) fn run_current_generation_damaged_metadata_restores_stashed_old_gate() {
    let tmp = tempfile::tempdir().expect("tmp");
    let config_dir = tmp.path().join("config");
    let (m1_dig, m1_text, s1_text, e1_bytes, sig_text, signer) =
        build_signed_python_tx_bundle("1.0.0", &tmp.path().join("keys"), &config_dir);
    let e1_sha = sha256_hex(&e1_bytes);
    let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
    let v1_hex = installed::digest_dir_name(&gen1);

    let write_signed_dir = |dir: &std::path::Path, conf_json: Option<&str>| {
        write_tx_dir(dir, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(dir.join(signature::SIGNATURE), &sig_text).expect("write sig");
        let conf_digest = conf_json.map(|body| {
            std::fs::write(dir.join(CONFORMANCE), body).expect("write conformance");
            format!("sha256:{}", sha256_hex(body.as_bytes()))
        });
        let mut rec = json!({
            "executable": TX_BUNDLE,
            "executable_sha256": e1_sha,
            "trust": "trusted",
            "signer": signer
        });
        if let Some(dig) = conf_digest {
            rec["conformance"] = json!(dig);
        }
        std::fs::write(
            dir.join(installed::INSTALL),
            serde_json::to_string_pretty(&rec).expect("install json"),
        )
        .expect("write install");
    };

    // Case A: `.current == v1_hex`, `<v1_hex>` is missing `bundle.sig` despite `signer: Some(...)`.
    let root_a = tmp.path().join("case-a");
    let bdir_a = root_a.join(TX_BUNDLE);
    let dest_a = bdir_a.join(&v1_hex);
    let old_a = bdir_a.join(format!(".{v1_hex}.old"));
    write_signed_dir(&old_a, None);
    write_signed_dir(&dest_a, None);
    std::fs::remove_file(dest_a.join(signature::SIGNATURE)).expect("rm bundle.sig");
    std::fs::write(bdir_a.join(installed::CURRENT), &v1_hex).expect("write .current");

    let _ = installed::load_from_roots(&[root_a.as_path()], &Default::default());
    assert!(
        !old_a.exists(),
        ".<v1>.old must be restored over missing-sig <v1>"
    );
    assert_eq!(
        std::fs::read_to_string(dest_a.join(signature::SIGNATURE))
            .expect("restored bundle.sig must exist"),
        sig_text
    );

    // Case B: `.current == v1_hex`, `<v1_hex>/bundle.sig` is unreadable (`0o000`).
    let root_b = tmp.path().join("case-b");
    let bdir_b = root_b.join(TX_BUNDLE);
    let dest_b = bdir_b.join(&v1_hex);
    let old_b = bdir_b.join(format!(".{v1_hex}.old"));
    write_signed_dir(&old_b, None);
    write_signed_dir(&dest_b, None);
    std::fs::set_permissions(
        dest_b.join(signature::SIGNATURE),
        std::fs::Permissions::from_mode(0o000),
    )
    .expect("chmod 000 sig");
    std::fs::write(bdir_b.join(installed::CURRENT), &v1_hex).expect("write .current");

    let _ = installed::load_from_roots(&[root_b.as_path()], &Default::default());
    assert!(
        !old_b.exists(),
        ".<v1>.old must be restored over unreadable-sig <v1>"
    );
    assert_eq!(
        std::fs::read_to_string(dest_b.join(signature::SIGNATURE))
            .expect("restored bundle.sig must be readable"),
        sig_text
    );

    // Case C: `.current == v1_hex`, `<v1_hex>/conformance.json` digest mismatches `install.json`.
    let root_c = tmp.path().join("case-c");
    let bdir_c = root_c.join(TX_BUNDLE);
    let dest_c = bdir_c.join(&v1_hex);
    let old_c = bdir_c.join(format!(".{v1_hex}.old"));
    let good_conf = r#"{"passed":true,"suite":"r15-good"}"#;
    write_signed_dir(&old_c, Some(good_conf));
    write_signed_dir(&dest_c, Some(good_conf));
    std::fs::write(
        dest_c.join(CONFORMANCE),
        b"{\"passed\":false,\"tampered\":true}",
    )
    .expect("corrupt conformance");
    std::fs::write(bdir_c.join(installed::CURRENT), &v1_hex).expect("write .current");

    let _ = installed::load_from_roots(&[root_c.as_path()], &Default::default());
    assert!(!old_c.exists());
    assert_eq!(
        std::fs::read_to_string(dest_c.join(CONFORMANCE)).expect("read restored conformance"),
        good_conf
    );

    // Case D: `.current == v1_hex`, `<v1_hex>/class.json` is invalid JSON.
    let root_d = tmp.path().join("case-d");
    let bdir_d = root_d.join(TX_BUNDLE);
    let dest_d = bdir_d.join(&v1_hex);
    let old_d = bdir_d.join(format!(".{v1_hex}.old"));
    write_signed_dir(&old_d, None);
    write_signed_dir(&dest_d, None);
    std::fs::write(dest_d.join(CLASS), b"{not-valid-recorded-json").expect("corrupt class.json");
    std::fs::write(bdir_d.join(installed::CURRENT), &v1_hex).expect("write .current");

    let _ = installed::load_from_roots(&[root_d.as_path()], &Default::default());
    assert!(!old_d.exists());
    assert!(
        !dest_d.join(CLASS).exists(),
        "corrupted class.json directory must be replaced by intact .<v1>.old"
    );
}
