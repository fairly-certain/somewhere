//! Wave-3 Slice W3-R14 acceptance gates for `daemon/extensions/`:
//!   1. R11 #1: Same-generation reapply with identical executable bytes under a *different*
//!      executable filename (`r7-tx-pack` -> `r7-tx-pack-alt`) swaps atomically, preserves the
//!      executable inode via `hard_link`, removes the old executable name, and restarts cleanly.
//!   2. R11 #2: Symlink or unreadable (`0o000`) `bundle.sig` inside pre-existing `<digest>/` is
//!      preserved intact (never unlinked) when an upgrade rolls back.
//!   3. R11 #3: Same-generation reapply changing `(install.json, bundle.sig)` atomically swaps
//!      `.<digest>.tmp -> <digest>` (new dir inode, preserved exe inode), and startup recovery
//!      cleanly handles `.<digest>.tmp`, missing `<digest>`, `.current != digest`, and
//!      `.current == digest`.

use std::collections::VecDeque;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::{Arc, Mutex};

use serde_json::json;
use sw_extensions::installed::{self, Trust};
use sw_extensions::signature;
use sw_extensions::upgrade::{BundleFetcher, FetchedBundle};
use sw_kernel::{ContextId, Principal};

use super::r7_gates::{QueueFetcher, TX_BUNDLE, TX_PING_CAP, build_tx_bundle_parts};
use super::r12_gates::{fetched_tx, register_upgrade, write_tx_dir};
use super::r13_gates::build_signed_python_tx_bundle;
use crate::{allow_policy, sha256_hex, start_stock_daemon_with_runtime, submit_and_settle};

// ---------------------------------------------------------------------------
// Gate 1 (R11 #1): Same-generation reapply with renamed executable filename
// ---------------------------------------------------------------------------

pub(crate) fn run_same_gen_renamed_executable_hardlink_gate() {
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
            build_tx_bundle_parts("1.0.0", "v1-r14-rename-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        let gen1_dir = bundle_dir.join(&v1_hex);
        write_tx_dir(&gen1_dir, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");

        let old_exe = gen1_dir.join(TX_BUNDLE);
        let alt_name = "r7-tx-pack-alt";
        let alt_exe = gen1_dir.join(alt_name);
        let original_exe_ino = std::fs::metadata(&old_exe).expect("stat old exe").ino();

        // Same manifest + schemas + identical executable bytes -> IDENTICAL generation digest,
        // but under a brand-new executable filename `r7-tx-pack-alt`!
        let mut renamed_fetch = fetched_tx("1.0.0", m1_text, s1_text, e1_bytes);
        renamed_fetch.executable_name = alt_name.into();
        let fetcher: Arc<dyn BundleFetcher> =
            Arc::new(QueueFetcher(Mutex::new(VecDeque::from([renamed_fetch]))));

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
            "r14-1-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        let reapply = submit_and_settle(
            daemon,
            person.clone(),
            "r14-1-reapply-renamed-exe",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "1.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            reapply.record.state.as_str(),
            "succeeded",
            "same-generation reapply with renamed executable must succeed: {:?}",
            reapply.record.result
        );

        let updated = installed::read(&gen1_dir).expect("read renamed generation");
        assert_eq!(updated.generation, gen1);
        assert_eq!(
            updated.executable.file_name().and_then(|n| n.to_str()),
            Some(alt_name),
            "install.json must point to the renamed executable"
        );
        assert!(
            !old_exe.exists(),
            "old executable filename must be removed by atomic directory swap"
        );
        assert!(alt_exe.is_file(), "new executable filename must exist");
        assert_eq!(
            std::fs::metadata(&alt_exe).expect("stat alt exe").ino(),
            original_exe_ino,
            "hard-link must preserve the executable inode across filename rename"
        );

        // Stop & restart from disk to prove `host.rs` boots the renamed executable cleanly.
        let stop = submit_and_settle(
            daemon,
            daemon_principal.clone(),
            "r14-1-stop",
            sw_kernel::bundle::STOP,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(stop.record.state.as_str(), "succeeded");

        let restart = submit_and_settle(
            daemon,
            daemon_principal,
            "r14-1-restart",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            restart.record.state.as_str(),
            "succeeded",
            "restarting bundle with renamed executable must succeed: {:?}",
            restart.record.result
        );

        let ping = submit_and_settle(
            daemon,
            person,
            "r14-1-ping",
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
// Gate 2 (R11 #2): Symlink & unreadable `0o000` `bundle.sig` preserved intact on rollback
// ---------------------------------------------------------------------------

pub(crate) fn run_symlink_and_unreadable_sig_preserved_on_rollback_gate() {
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
            build_tx_bundle_parts("1.0.0", "v1-r14-sig-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let v1_hex = installed::digest_dir_name(&gen1);
        let gen1_dir = bundle_dir.join(&v1_hex);
        write_tx_dir(&gen1_dir, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");

        // Sub-case A: `<digest>/bundle.sig` is a symlink to an external sentinel file.
        let external_sig = tmp.path().join("external-bundle.sig");
        std::fs::write(&external_sig, b"sentinel-symlink-sig").expect("write external sig");
        let sig_path = gen1_dir.join(signature::SIGNATURE);
        std::os::unix::fs::symlink(&external_sig, &sig_path).expect("symlink bundle.sig");

        let v1_fetch = fetched_tx("1.0.0", m1_text, s1_text, e1_bytes);
        let fetcher: Arc<dyn BundleFetcher> = Arc::new(QueueFetcher(Mutex::new(VecDeque::from([
            v1_fetch.clone(),
            v1_fetch,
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
            "r14-2-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        // Block `.current` publication so Step 5 rolls back `<digest>/` from `.<digest>.old`.
        let blocker = bundle_dir.join(".current.upgrade.tmp");
        std::fs::create_dir_all(&blocker).expect("mkdir blocker");

        let fail_symlink = submit_and_settle(
            daemon,
            person.clone(),
            "r14-2-fail-symlink-sig",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "1.0.0", "action": "upgrade"}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(fail_symlink.record.state.as_str(), "failed");

        let sym_meta =
            std::fs::symlink_metadata(&sig_path).expect("symlink bundle.sig must survive rollback");
        assert!(
            sym_meta.file_type().is_symlink(),
            "bundle.sig must remain a symlink after rollback"
        );
        assert_eq!(
            std::fs::read_link(&sig_path).expect("readlink bundle.sig"),
            external_sig
        );
        assert_eq!(
            std::fs::read(&sig_path).expect("read symlink target"),
            b"sentinel-symlink-sig"
        );

        // Sub-case B: `<digest>/bundle.sig` is an unreadable `0o000` regular file.
        std::fs::remove_file(&sig_path).expect("rm symlink sig");
        std::fs::write(&sig_path, b"sentinel-unreadable-sig").expect("write 000 sig");
        std::fs::set_permissions(&sig_path, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");
        let orig_sig_ino = std::fs::symlink_metadata(&sig_path)
            .expect("stat 000 sig")
            .ino();

        let fail_unreadable = submit_and_settle(
            daemon,
            person,
            "r14-2-fail-unreadable-sig",
            sw_extensions::upgrade::CAPABILITY,
            json!({"bundle": TX_BUNDLE, "version": "1.0.0", "action": "upgrade"}),
            default_ctx,
        )
        .await;
        std::fs::remove_dir_all(&blocker).expect("rm blocker");
        assert_eq!(fail_unreadable.record.state.as_str(), "failed");

        let after_meta = std::fs::symlink_metadata(&sig_path)
            .expect("unreadable 0o000 bundle.sig must survive rollback");
        assert!(after_meta.is_file() && !after_meta.file_type().is_symlink());
        assert_eq!(
            after_meta.ino(),
            orig_sig_ino,
            "unreadable bundle.sig inode must be preserved intact by directory stash rollback"
        );
        assert_eq!(after_meta.permissions().mode() & 0o777, 0o000);
        std::fs::set_permissions(&sig_path, std::fs::Permissions::from_mode(0o644))
            .expect("restore readable mode");
        assert_eq!(
            std::fs::read(&sig_path).expect("read restored 000 sig"),
            b"sentinel-unreadable-sig"
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

// ---------------------------------------------------------------------------
// Gate 3 (R11 #3): Atomic metadata swap (dir rename + hard-link exe) & `.current`-aware recovery
// ---------------------------------------------------------------------------

pub(crate) fn run_atomic_metadata_swap_and_crash_recovery_gate() {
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

        // Start with unsigned Trusted `<v1_hex>/` (no `signer` in `install.json`, no `bundle.sig`).
        write_tx_dir(&gen1_dir, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(bundle_dir.join(installed::CURRENT), &v1_hex).expect("write .current");
        let exe_path = gen1_dir.join(TX_BUNDLE);
        let original_dir_ino = std::fs::metadata(&gen1_dir).expect("stat gen1 dir").ino();
        let original_exe_ino = std::fs::metadata(&exe_path).expect("stat gen1 exe").ino();

        // Reapply SAME generation with signed metadata -> changes BOTH `install.json` (`signer`)
        // AND `bundle.sig` (absent -> present) via atomic `.<v1_hex>.tmp -> <v1_hex>` swap!
        let signed_fetch = FetchedBundle {
            manifest_json: m1_text.clone(),
            schemas_json: s1_text.clone(),
            executable_name: TX_BUNDLE.into(),
            executable_sha256: e1_sha.clone(),
            executable_bytes: e1_bytes.clone(),
            bundle_sig: Some(sig_text.clone()),
            conformance_json: None,
            conformance_sig: None,
            signer: Some(signer.clone()),
            version: "1.0.0".into(),
            resolved_reference: Some("mock://r7-tx-pack:1.0.0".into()),
        };
        let fetcher: Arc<dyn BundleFetcher> =
            Arc::new(QueueFetcher(Mutex::new(VecDeque::from([signed_fetch]))));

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
            "r14-3-start-v1",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(start_v1.record.state.as_str(), "succeeded");

        let reapply_signed = submit_and_settle(
            daemon,
            person,
            "r14-3-reapply-signed",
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
            reapply_signed.record.state.as_str(),
            "succeeded",
            "same-generation metadata swap must succeed: {:?}",
            reapply_signed.record.result
        );

        let after_dir_ino = std::fs::metadata(&gen1_dir).expect("stat gen1 dir after").ino();
        let after_exe_ino = std::fs::metadata(&exe_path).expect("stat gen1 exe after").ino();
        assert_ne!(
            after_dir_ino, original_dir_ino,
            "metadata change must swap via atomic directory rename (.<digest>.tmp -> <digest>), not in-place per-file mutation"
        );
        assert_eq!(
            after_exe_ino, original_exe_ino,
            "atomic directory swap must preserve executable inode via hard_link"
        );
        let persisted = installed::read(&gen1_dir).expect("read updated gen1");
        assert_eq!(persisted.trust, Trust::Trusted);
        assert_eq!(persisted.signer.as_deref(), Some(signer.as_str()));
        assert_eq!(
            std::fs::read_to_string(gen1_dir.join(signature::SIGNATURE)).expect("read bundle.sig"),
            sig_text
        );
        assert!(!bundle_dir.join(format!(".{v1_hex}.tmp")).exists());
        assert!(!bundle_dir.join(format!(".{v1_hex}.old")).exists());

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();

        // Crash Recovery Case 1: `.<v1_hex>.old` present, `<v1_hex>` missing, leftover `.<v1_hex>.tmp`.
        let crash1_root = tmp.path().join("crash1-bundles");
        let crash1_bdir = crash1_root.join(TX_BUNDLE);
        let crash1_old = crash1_bdir.join(format!(".{v1_hex}.old"));
        let crash1_tmp = crash1_bdir.join(format!(".{v1_hex}.tmp"));
        write_tx_dir(&crash1_old, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        write_tx_dir(&crash1_tmp, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(crash1_bdir.join(installed::CURRENT), &v1_hex).expect("write .current");
        assert!(!crash1_bdir.join(&v1_hex).exists());

        let loaded1 = installed::load_from_roots(&[crash1_root.as_path()], &Default::default());
        assert!(!crash1_tmp.exists(), "leftover .<digest>.tmp must be removed");
        assert!(!crash1_old.exists(), ".<digest>.old must be moved back to <digest>");
        assert!(crash1_bdir.join(&v1_hex).is_dir());
        assert!(loaded1.installed.iter().any(|i| i.generation == gen1));

        // Crash Recovery Case 2: cross-generation crash AFTER `rename(.v1.tmp, v1)` and BEFORE
        // `write_current_pointer(v1)` -> `.current == v2`, `<v1>` has uncommitted signed metadata,
        // `.<v1>.old` has pre-crash unsigned metadata -> MUST restore pre-crash `.<v1>.old`!
        let self_exe = std::env::current_exe().expect("self exe");
        let (m2_dig, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-r14-crash-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let gen2 = installed::generation(&m2_dig.parse().expect("digest"), &e2_sha).expect("gen2");
        let v2_hex = installed::digest_dir_name(&gen2);

        let crash2_root = tmp.path().join("crash2-bundles");
        let crash2_bdir = crash2_root.join(TX_BUNDLE);
        let crash2_v1 = crash2_bdir.join(&v1_hex);
        let crash2_v1_old = crash2_bdir.join(format!(".{v1_hex}.old"));
        write_tx_dir(&crash2_bdir.join(&v2_hex), &m2_text, &s2_text, &e2_bytes, &e2_sha);
        // Pre-crash `.<v1>.old` is unsigned (no `signer`, no `bundle.sig`).
        write_tx_dir(&crash2_v1_old, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        // Uncommitted `<v1>` has `signer` + `bundle.sig`.
        write_tx_dir(&crash2_v1, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(crash2_v1.join(signature::SIGNATURE), &sig_text).expect("write sig");
        std::fs::write(
            crash2_v1.join(installed::INSTALL),
            serde_json::to_string_pretty(&json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted",
                "signer": signer
            }))
            .expect("install"),
        )
        .expect("write uncommitted install");
        std::fs::write(crash2_bdir.join(installed::CURRENT), &v2_hex).expect("write .current v2");

        let loaded2 = installed::load_from_roots(&[crash2_root.as_path()], &Default::default());
        assert!(
            !crash2_v1_old.exists(),
            ".<v1>.old must be restored over uncommitted <v1> when .current != v1"
        );
        let recovered_v1 = installed::read(&crash2_v1).expect("read restored v1");
        assert_eq!(
            recovered_v1.signer, None,
            "pre-crash unsigned <v1> must be restored when .current still points to v2"
        );
        assert!(
            !crash2_v1.join(signature::SIGNATURE).exists(),
            "uncommitted bundle.sig must be discarded when restoring pre-crash <v1>"
        );
        assert_eq!(loaded2.current.get(TX_BUNDLE), Some(&gen2));

        // Crash Recovery Case 3: crash AFTER `write_current_pointer(v1)` and BEFORE Step 6 cleanup
        // -> `.current == v1`, `<v1>` is complete signed dir, `.<v1>.old` is stale old dir ->
        // MUST keep committed `<v1>` and delete `.<v1>.old`!
        let crash3_root = tmp.path().join("crash3-bundles");
        let crash3_bdir = crash3_root.join(TX_BUNDLE);
        let crash3_v1 = crash3_bdir.join(&v1_hex);
        let crash3_v1_old = crash3_bdir.join(format!(".{v1_hex}.old"));
        write_tx_dir(&crash3_v1_old, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        write_tx_dir(&crash3_v1, &m1_text, &s1_text, &e1_bytes, &e1_sha);
        std::fs::write(crash3_v1.join(signature::SIGNATURE), &sig_text).expect("write sig");
        std::fs::write(
            crash3_v1.join(installed::INSTALL),
            serde_json::to_string_pretty(&json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted",
                "signer": signer
            }))
            .expect("install"),
        )
        .expect("write committed install");
        std::fs::write(crash3_bdir.join(installed::CURRENT), &v1_hex).expect("write .current v1");

        let loaded3 = installed::load_from_roots(&[crash3_root.as_path()], &Default::default());
        assert!(!crash3_v1_old.exists(), "stale .<v1>.old must be removed");
        let kept_v1 = installed::read(&crash3_v1).expect("read committed v1");
        assert_eq!(kept_v1.signer.as_deref(), Some(signer.as_str()));
        assert!(crash3_v1.join(signature::SIGNATURE).is_file());
        assert_eq!(loaded3.current.get(TX_BUNDLE), Some(&gen1));
    });
}
