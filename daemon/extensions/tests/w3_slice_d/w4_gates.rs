//! Wave-4 verification gates for `daemon/extensions/`:
//!   1. Upgrading `v1 -> v2` and rolling back `v2 -> v1` succeeds when `.current` starts as
//!      (a) a relative contained symlink and (b) an absolute contained symlink.
//!   2. Starting a stock daemon with an empty bundle store and pre-configured
//!      `[bundles.<id>].settings` registers `Modules` with those settings so the first
//!      `kernel.module.upgrade.v1` installation succeeds and preserves lifecycle registration.

use std::collections::{BTreeMap, VecDeque};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_extensions::installed;
use sw_extensions::upgrade::BundleFetcher;
use sw_kernel::{ContextId, Principal, ViewRequest};

use super::r7_gates::{QueueFetcher, TX_BUNDLE, TX_PING_CAP, build_tx_bundle_parts};
use super::r12_gates::{fetched_tx, register_upgrade};
use crate::{
    allow_policy, sha256_hex, start_stock_daemon_with_runtime, submit_and_settle, write_wrapper,
};

fn run_symlink_upgrade_and_rollback_case(absolute: bool) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        std::fs::create_dir_all(&bundles).expect("mkdir bundles");
        let self_exe = std::env::current_exe().expect("self exe");

        let (m1_dig, m1_text, s1_text, e1_bytes) =
            build_tx_bundle_parts("1.0.0", "v1-w4-sym-view", None, &self_exe);
        let e1_sha = sha256_hex(&e1_bytes);
        let gen1 = installed::generation(&m1_dig.parse().expect("digest"), &e1_sha).expect("gen1");
        let hex1 = installed::digest_dir_name(&gen1);
        let bdir = bundles.join(TX_BUNDLE);
        let gen1_dir = bdir.join(&hex1);
        std::fs::create_dir_all(&gen1_dir).expect("mkdir gen1");
        std::fs::write(gen1_dir.join(installed::MANIFEST), &m1_text).expect("m1");
        std::fs::write(gen1_dir.join(installed::SCHEMAS), &s1_text).expect("s1");
        let exe1_path = gen1_dir.join(TX_BUNDLE);
        std::fs::write(&exe1_path, &e1_bytes).expect("e1");
        std::fs::set_permissions(&exe1_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            gen1_dir.join(installed::INSTALL),
            json!({
                "executable": TX_BUNDLE,
                "executable_sha256": e1_sha,
                "trust": "trusted"
            })
            .to_string(),
        )
        .expect("i1");

        let current_ptr = bdir.join(installed::CURRENT);
        if absolute {
            let abs_gen1 = std::fs::canonicalize(&gen1_dir).expect("canon gen1");
            std::os::unix::fs::symlink(&abs_gen1, &current_ptr).expect("abs symlink .current");
        } else {
            std::os::unix::fs::symlink(&hex1, &current_ptr).expect("rel symlink .current");
        }

        let (m2_dig, m2_text, s2_text, e2_bytes) =
            build_tx_bundle_parts("2.0.0", "v2-w4-sym-view", None, &self_exe);
        let e2_sha = sha256_hex(&e2_bytes);
        let gen2 = installed::generation(&m2_dig.parse().expect("digest"), &e2_sha).expect("gen2");
        let hex2 = installed::digest_dir_name(&gen2);
        let fetcher: Arc<dyn BundleFetcher> =
            Arc::new(QueueFetcher(Mutex::new(VecDeque::from([fetched_tx(
                "2.0.0", m2_text, s2_text, e2_bytes,
            )]))));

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
        let person = Principal::Person("example@mac".into());
        let ctx = ContextId::default();

        let start = submit_and_settle(
            daemon,
            Principal::Daemon(daemon.info().id),
            "w4-sym-start",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            ctx.clone(),
        )
        .await;
        assert_eq!(start.record.state.as_str(), "succeeded");

        let up = submit_and_settle(
            daemon,
            person.clone(),
            "w4-sym-upgrade",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "version": "2.0.0"}),
            ctx.clone(),
        )
        .await;
        assert_eq!(
            up.record.state.as_str(),
            "succeeded",
            "upgrade from symlink .current (absolute={absolute}) must succeed: {:?}",
            up.record.result
        );
        assert_eq!(
            std::fs::read_to_string(&current_ptr).expect("read .current"),
            hex2
        );
        assert!(gen1_dir.join(installed::MANIFEST).is_file());
        let p_v2 = submit_and_settle(
            daemon,
            person.clone(),
            "w4-sym-ping-v2",
            TX_PING_CAP,
            json!({}),
            ctx.clone(),
        )
        .await;
        assert_eq!(p_v2.record.state.as_str(), "succeeded");
        assert_eq!(
            p_v2.record.result.as_ref().expect("res").output["version"],
            json!("2.0.0")
        );
        let v2_view = daemon
            .view(ViewRequest {
                view: "v2-w4-sym-view".into(),
                ..ViewRequest::default()
            })
            .await
            .expect("v2 view live");
        assert!(!v2_view.rows.is_empty());

        let rb = submit_and_settle(
            daemon,
            person.clone(),
            "w4-sym-rollback",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "action": "rollback"}),
            ctx.clone(),
        )
        .await;
        assert_eq!(
            rb.record.state.as_str(),
            "succeeded",
            "rollback after symlink upgrade (absolute={absolute}) must succeed: {:?}",
            rb.record.result
        );
        assert_eq!(
            std::fs::read_to_string(&current_ptr).expect("read restored .current"),
            hex1
        );
        let p_after = submit_and_settle(
            daemon,
            person,
            "w4-sym-ping-after",
            TX_PING_CAP,
            json!({}),
            ctx,
        )
        .await;
        assert_eq!(p_after.record.state.as_str(), "succeeded");
        assert_eq!(
            p_after.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}

pub(crate) fn run_symlink_current_upgrade_and_rollback_gate() {
    run_symlink_upgrade_and_rollback_case(false);
    run_symlink_upgrade_and_rollback_case(true);
}

pub(crate) fn run_fresh_install_preserves_settings_and_modules_gate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let tmp = tempfile::tempdir().expect("tmp");
        let bundles = tmp.path().join("bundles");
        std::fs::create_dir_all(&bundles).expect("mkdir empty bundles");
        let self_exe = std::env::current_exe().expect("self exe");

        // Build a bundle whose `config_schema` requires `org_slug`.
        let (_, base_m, s_text, _) =
            build_tx_bundle_parts("1.0.0", "v1-w4-fresh-view", None, &self_exe);
        let mut manifest_val: Value = serde_json::from_str(&base_m).expect("parse manifest");
        manifest_val.as_object_mut().expect("obj").insert(
            "config_schema".into(),
            json!({
                "type": "object",
                "required": ["org_slug"],
                "properties": {
                    "org_slug": {"type": "string", "minLength": 1}
                }
            }),
        );
        let m_text = serde_json::to_string_pretty(&manifest_val).expect("manifest");
        let m_dig = sw_digest::digest::<sw_digest::Bundle>(&m_text).expect("digest");
        let tmp_wrap = tempfile::tempdir().expect("wrap");
        let e_bytes = write_wrapper(
            &tmp_wrap.path().join(TX_BUNDLE),
            &self_exe,
            &["--w3d-tx", "1.0.0", &m_dig.to_string()],
        );
        let fetcher: Arc<dyn BundleFetcher> =
            Arc::new(QueueFetcher(Mutex::new(VecDeque::from([fetched_tx(
                "1.0.0",
                m_text.clone(),
                s_text,
                e_bytes,
            )]))));

        let runtime = sw_extensions::RuntimeConfig {
            bundle_settings: BTreeMap::from([(TX_BUNDLE.into(), json!({"org_slug": "acme"}))]),
            ..Default::default()
        };
        let stock = start_stock_daemon_with_runtime(
            tmp.path(),
            &bundles,
            runtime,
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
        let person = Principal::Person("example@mac".into());
        let ctx = ContextId::default();

        // First-time install on an empty bundles/ dir MUST validate against configured settings,
        // succeed, expose its view, and have kernel.module.{start,stop}.v1 registered.
        let install = submit_and_settle(
            daemon,
            person.clone(),
            "w4-fresh-install",
            sw_kernel::bundle::UPGRADE,
            json!({"bundle": TX_BUNDLE, "version": "1.0.0"}),
            ctx.clone(),
        )
        .await;
        assert_eq!(
            install.record.state.as_str(),
            "succeeded",
            "fresh install with pre-configured settings must succeed: {:?}",
            install.record.result
        );

        let ping_first = submit_and_settle(
            daemon,
            person.clone(),
            "w4-fresh-ping-1",
            TX_PING_CAP,
            json!({}),
            ctx.clone(),
        )
        .await;
        assert_eq!(ping_first.record.state.as_str(), "succeeded");
        assert_eq!(
            ping_first.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );
        let view = daemon
            .view(ViewRequest {
                view: "v1-w4-fresh-view".into(),
                ..ViewRequest::default()
            })
            .await
            .expect("fresh install view live");
        assert!(!view.rows.is_empty());

        let stop = submit_and_settle(
            daemon,
            Principal::Daemon(daemon.info().id),
            "w4-fresh-stop",
            sw_kernel::bundle::STOP,
            json!({"bundle": TX_BUNDLE}),
            ctx.clone(),
        )
        .await;
        assert_eq!(
            stop.record.state.as_str(),
            "succeeded",
            "module lifecycle handlers must be registered on fresh install: {:?}",
            stop.record.result
        );

        let restart = submit_and_settle(
            daemon,
            Principal::Daemon(daemon.info().id),
            "w4-fresh-start",
            sw_kernel::bundle::START,
            json!({"bundle": TX_BUNDLE}),
            ctx.clone(),
        )
        .await;
        assert_eq!(
            restart.record.state.as_str(),
            "succeeded",
            "restarting fresh-installed bundle must succeed: {:?}",
            restart.record.result
        );

        let ping =
            submit_and_settle(daemon, person, "w4-fresh-ping", TX_PING_CAP, json!({}), ctx).await;
        assert_eq!(ping.record.state.as_str(), "succeeded");
        assert_eq!(
            ping.record.result.as_ref().expect("res").output["version"],
            json!("1.0.0")
        );

        stock.started.daemon.stop();
        let _ = stock.started.thread.join();
    });
}
