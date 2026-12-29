//! Regression tests for Astra High findings #9-#12.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use tempfile::TempDir;

use crate::daemon_gate::{
    DaemonRunning, check_idle, daemon_healthy, reconcile_and_give_way, wait_for_daemon_health,
};
use crate::layout::{
    UpdaterClock as _, UpgradeEvidence, UpgradeReceipt, bin_path, current_link, install_root,
    upgrade_evidence_path, upgrade_receipts_path,
};
use crate::links::{
    ActivateRequest, activate_release, atomic_symlink, is_managed_swd_link, preflight_links,
};
use crate::manifest::{
    CHANNEL_STABLE, ComponentRelease, PlatformRelease, ReleaseManifest, canonicalize_manifest,
    default_protocols, encode_release_manifest,
};
use crate::manifest_binary::sha256_bytes_hex;
use crate::tests::{FakeClock, write_exec};
use crate::transaction::{TxInput, UpdaterOptions};
use crate::transaction_ops::{auto_rollback, is_daemon_managed};

pub(crate) fn sample_manifest_with(
    channel: &str,
    version: &str,
    components: &[(&str, &[u8])],
) -> (ReleaseManifest, Vec<u8>, String, String) {
    let mut comps = BTreeMap::new();
    for (name, bytes) in components {
        let sha = sha256_bytes_hex(bytes);
        let is_local = channel == crate::manifest::CHANNEL_LOCAL;
        comps.insert(
            (*name).to_owned(),
            ComponentRelease {
                archive: if is_local {
                    String::new()
                } else {
                    format!("{name}_linux_amd64.tar.gz")
                },
                archive_sha256: if is_local { String::new() } else { sha.clone() },
                binary: (*name).to_owned(),
                binary_sha256: sha,
                size: bytes.len() as i64,
                privileged: false,
            },
        );
    }
    let mut platforms = BTreeMap::new();
    platforms.insert(
        "linux-amd64".to_owned(),
        PlatformRelease {
            components: comps,
            bundles: BTreeMap::new(),
        },
    );
    let manifest = ReleaseManifest {
        build_version: version.to_owned(),
        schema_version: 2,
        version: version.to_owned(),
        channel: channel.to_owned(),
        commit: "abcdef12".to_owned(),
        dirty: false,
        build_date: "2026-12-01T00:00:00Z".to_owned(),
        protocols: default_protocols(),
        platforms,
        clients: BTreeMap::new(),
    };
    let canonical = encode_release_manifest(&manifest).expect("encode");
    let (_, digest, digest12) = canonicalize_manifest(&canonical).expect("canon");
    (manifest, canonical, digest, digest12)
}

fn spawn_mock_swd(
    socket: &Path,
    routes: Arc<Mutex<BTreeMap<String, (u16, String)>>>,
) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let _ = fs::remove_file(socket);
    let listener = UnixListener::bind(socket).expect("bind unix socket");
    listener.set_nonblocking(true).expect("nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or_default();
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let (status, body) = routes
                        .lock()
                        .expect("routes lock")
                        .get(path)
                        .cloned()
                        .unwrap_or((404, r#"{"error":"not found"}"#.to_owned()));
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (stop, handle)
}

#[test]
fn finding_9_unmanaged_swd_is_never_treated_as_managed_or_replaced() {
    let home = TempDir::new().expect("home");
    let root = install_root(home.path());
    let foreign_swd = bin_path(home.path(), "swd");
    write_exec(&foreign_swd, b"unrelated-swd");

    let mut opts = UpdaterOptions::new(home.path(), "v1.0.0");
    opts.host_os = "linux".to_owned();
    opts.host_arch = "amd64".to_owned();
    opts.daemon_socket = Some(home.path().join("missing.sock"));
    assert!(!is_daemon_managed(&opts));

    let rel_dir = root.join("releases/v1.0.0-0123456789ab");
    write_exec(&rel_dir.join("linux-amd64/somewhere"), b"somewhere");
    write_exec(&rel_dir.join("linux-amd64/swd"), b"swd");
    let (manifest, _, _, _) = sample_manifest_with(
        CHANNEL_STABLE,
        "v1.0.0",
        &[("somewhere", b"somewhere"), ("swd", b"swd")],
    );

    // --apply-daemon must fail closed.
    let err = preflight_links(home.path(), "linux-amd64", true).expect_err("apply_daemon");
    assert_eq!(err.code, "SW_UPDATE_COLLISION");

    // Automatic activation when daemon_managed=true (e.g. live socket) must also fail closed
    // BEFORE flipping current or somewhere.
    let mut err_buf = Vec::new();
    let err = activate_release(
        &ActivateRequest {
            home: home.path(),
            platform: "linux-amd64",
            release_dir: &rel_dir,
            manifest: &manifest,
            apply_daemon: false,
            daemon_managed: true,
            path_env: "",
        },
        &mut err_buf,
    )
    .expect_err("daemon_managed collision");
    assert_eq!(err.code, "SW_UPDATE_COLLISION");
    assert!(fs::symlink_metadata(current_link(&root)).is_err());
    assert_eq!(fs::read(&foreign_swd).expect("untouched"), b"unrelated-swd");

    // Non-daemon activation leaves the unrelated swd untouched.
    activate_release(
        &ActivateRequest {
            home: home.path(),
            platform: "linux-amd64",
            release_dir: &rel_dir,
            manifest: &manifest,
            apply_daemon: false,
            daemon_managed: false,
            path_env: "",
        },
        &mut err_buf,
    )
    .expect("non-daemon ok");
    assert_eq!(
        fs::read(&foreign_swd).expect("still untouched"),
        b"unrelated-swd"
    );

    // Foreign symlink and versions/ symlink are rejected by is_managed_swd_link.
    fs::remove_file(&foreign_swd).expect("rm");
    atomic_symlink(Path::new("/tmp/other/swd"), &foreign_swd).expect("symlink");
    assert!(is_managed_swd_link(&foreign_swd, &root).is_err());
    atomic_symlink(&root.join("versions/v1.0.0/linux-amd64/swd"), &foreign_swd).expect("versions");
    assert!(is_managed_swd_link(&foreign_swd, &root).is_err());
    atomic_symlink(&root.join("current/linux-amd64/swd"), &foreign_swd).expect("current");
    assert!(is_managed_swd_link(&foreign_swd, &root).expect("managed").1);
}

#[test]
fn finding_10_if_idle_queries_live_swd_views_and_fails_closed() {
    let home = TempDir::new().expect("home");
    let socket = home.path().join("sw-api.sock");
    let routes = Arc::new(Mutex::new(BTreeMap::new()));
    let (stop, handle) = spawn_mock_swd(&socket, Arc::clone(&routes));
    // Ensure clean socket teardown even on panic.
    let mut opts = UpdaterOptions::new(home.path(), "v1.0.0");
    opts.daemon_socket = Some(socket.clone());

    {
        let mut r = routes.lock().expect("lock");
        r.insert(
            "/v1/daemon".to_owned(),
            (
                200,
                r#"{"cursor":"dmn_1:1:1","arguments":{"daemon":"dmn_1"},"rows":[]}"#.to_owned(),
            ),
        );
        r.insert(
            "/v1/views/operations?states=accepted,running,waiting,completing&rows=10".to_owned(),
            (200, r#"{"rows":[]}"#.to_owned()),
        );
        r.insert(
            "/v1/views/sessions?rows=10".to_owned(),
            (200, r#"{"rows":[]}"#.to_owned()),
        );
        r.insert(
            "/v1/views/vpn?rows=50".to_owned(),
            (200, r#"{"rows":[{"state":"ready"}]}"#.to_owned()),
        );
    }
    assert_eq!(check_idle(&opts).expect("idle"), None);

    // Active operation defers.
    routes.lock().expect("lock").insert(
        "/v1/views/operations?states=accepted,running,waiting,completing&rows=10".to_owned(),
        (
            200,
            r#"{"rows":[{"id":"op_abc","capability":"machine.start.v1","state":"running"}]}"#
                .to_owned(),
        ),
    );
    let reason = check_idle(&opts).expect("ok").expect("busy");
    assert!(reason.contains("op_abc"), "got: {reason}");

    // Active session defers.
    routes.lock().expect("lock").insert(
        "/v1/views/operations?states=accepted,running,waiting,completing&rows=10".to_owned(),
        (200, r#"{"rows":[]}"#.to_owned()),
    );
    routes.lock().expect("lock").insert(
        "/v1/views/sessions?rows=10".to_owned(),
        (200, r#"{"rows":[{"state":"active"}]}"#.to_owned()),
    );
    let reason = check_idle(&opts).expect("ok").expect("session busy");
    assert!(reason.contains("session"), "got: {reason}");

    // Active VPN sign-in defers.
    routes.lock().expect("lock").insert(
        "/v1/views/sessions?rows=10".to_owned(),
        (200, r#"{"rows":[]}"#.to_owned()),
    );
    routes.lock().expect("lock").insert(
        "/v1/views/vpn?rows=50".to_owned(),
        (200, r#"{"rows":[{"state":"waiting_for_code"}]}"#.to_owned()),
    );
    let reason = check_idle(&opts).expect("ok").expect("vpn busy");
    assert!(reason.contains("sign-in"), "got: {reason}");

    // HTTP 500 on operations fails closed.
    routes.lock().expect("lock").insert(
        "/v1/views/operations?states=accepted,running,waiting,completing&rows=10".to_owned(),
        (500, "boom".to_owned()),
    );
    let err = check_idle(&opts).expect_err("must fail closed");
    assert_eq!(err.code, "SW_UPDATE_IDLE_CHECK_FAILED");

    stop.store(true, Ordering::Release);
    let _ = handle.join();
}

#[test]
fn finding_11_health_gate_build_identity_same_build_and_pre_v8() {
    let before = DaemonRunning {
        daemon: "dmn_A".to_owned(),
        build: "v1.0.0-aaa".to_owned(),
        epoch: 7,
        serving_epoch: 7,
        api_min: Some(8),
        api_max: Some(9),
    };
    let wrong_build = DaemonRunning {
        daemon: "dmn_A".to_owned(),
        build: "v9.9.9-wrong".to_owned(),
        epoch: 8,
        serving_epoch: 8,
        api_min: Some(8),
        api_max: Some(9),
    };
    assert!(!daemon_healthy(Some(&before), &wrong_build, "v2.0.0-bbb"));

    let same_build_next = DaemonRunning {
        daemon: "dmn_A".to_owned(),
        build: "v1.0.0-aaa".to_owned(),
        epoch: 8,
        serving_epoch: 8,
        api_min: Some(8),
        api_max: Some(9),
    };
    assert!(daemon_healthy(
        Some(&before),
        &same_build_next,
        "v1.0.0-aaa"
    ));
    assert!(daemon_healthy(None, &same_build_next, "v1.0.0-aaa"));

    // Waits through give-way while old daemon answers, succeeds when new build starts.
    let home = TempDir::new().expect("home");
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_p = Arc::clone(&calls);
    let before_p = before.clone();
    let mut opts = UpdaterOptions::new(home.path(), "v1.0.0");
    opts.clock = Some(FakeClock::new(1_796_083_200));
    opts.health_gate_timeout_ms = Some(15_000);
    opts.health_gate_poll_ms = Some(5_000);
    opts.probe_daemon = Some(Arc::new(move |_| {
        let n = calls_p.fetch_add(1, Ordering::SeqCst);
        if n < 5 {
            Ok(Some(before_p.clone()))
        } else {
            Ok(Some(DaemonRunning {
                daemon: "dmn_A".to_owned(),
                build: "v2.0.0-bbb".to_owned(),
                epoch: 8,
                serving_epoch: 8,
                api_min: Some(8),
                api_max: Some(9),
            }))
        }
    }));
    wait_for_daemon_health(&opts, Some(&before), "v2.0.0-bbb").expect("waits cleanly");

    // Pre-v8 daemon calls stop_daemon instead of give_way_daemon.
    let stopped_called = Arc::new(AtomicBool::new(false));
    let gw_called = Arc::new(AtomicBool::new(false));
    let sc = Arc::clone(&stopped_called);
    let gc = Arc::clone(&gw_called);
    opts.stop_daemon = Some(Arc::new(move || {
        sc.store(true, Ordering::Release);
        Ok(())
    }));
    opts.give_way_daemon = Some(Arc::new(move |_, _| {
        gc.store(true, Ordering::Release);
        Ok(())
    }));
    let pre_v8 = DaemonRunning {
        api_min: Some(7),
        api_max: Some(7),
        ..before.clone()
    };
    assert!(reconcile_and_give_way(&opts, true, Some(&pre_v8)).expect("pre-v8"));
    assert!(stopped_called.load(Ordering::Acquire));
    assert!(!gw_called.load(Ordering::Acquire));

    // Supervisor returning stopped=true skips give-way completely.
    stopped_called.store(false, Ordering::Release);
    opts.reconcile_supervisor = Some(Arc::new(|_| Ok(true)));
    assert!(reconcile_and_give_way(&opts, true, Some(&before)).expect("supervisor stopped"));
    assert!(!gw_called.load(Ordering::Acquire));
}

#[test]
fn finding_12_auto_rollback_restarts_and_probes_previous_daemon() {
    let home = TempDir::new().expect("home");
    let root = install_root(home.path());
    let rel1 = root.join("releases/v1.0.0-0123456789ab");
    let rel2 = root.join("releases/v2.0.0-abcdef012345");
    write_exec(&rel1.join("linux-amd64/somewhere"), b"sw1");
    write_exec(&rel2.join("linux-amd64/somewhere"), b"sw2");
    let (m2, c2, d2, d2_12) =
        sample_manifest_with(CHANNEL_STABLE, "v2.0.0", &[("somewhere", b"sw2")]);
    atomic_symlink(&rel1, &current_link(&root)).expect("cur");
    atomic_symlink(
        &rel1.join("linux-amd64/somewhere"),
        &bin_path(home.path(), "somewhere"),
    )
    .expect("active");
    let mut err_buf = Vec::new();
    let act = activate_release(
        &ActivateRequest {
            home: home.path(),
            platform: "linux-amd64",
            release_dir: &rel2,
            manifest: &m2,
            apply_daemon: false,
            daemon_managed: false,
            path_env: "",
        },
        &mut err_buf,
    )
    .expect("activate");

    let stop_count = Arc::new(AtomicUsize::new(0));
    let start_count = Arc::new(AtomicUsize::new(0));
    let sc = Arc::clone(&stop_count);
    let stc = Arc::clone(&start_count);
    let before = DaemonRunning {
        daemon: "dmn_A".to_owned(),
        build: "v1.0.0-old".to_owned(),
        epoch: 1,
        serving_epoch: 1,
        api_min: Some(8),
        api_max: Some(9),
    };
    let mut opts = UpdaterOptions::new(home.path(), "v1.0.0");
    opts.host_os = "linux".to_owned();
    opts.host_arch = "amd64".to_owned();
    opts.stop_daemon = Some(Arc::new(move || {
        sc.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    opts.start_previous_daemon = Some(Arc::new(move || {
        stc.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    // Still answering with failed build => rollback_ok MUST be false!
    opts.probe_daemon = Some(Arc::new(|_| {
        Ok(Some(DaemonRunning {
            daemon: "dmn_A".to_owned(),
            build: "v2.0.0-bad".to_owned(),
            epoch: 2,
            serving_epoch: 2,
            api_min: Some(8),
            api_max: Some(9),
        }))
    }));
    let clk = FakeClock::new(1_796_083_200);
    let tx = TxInput {
        release_version: "v2.0.0".to_owned(),
        release_dir_name: format!("v2.0.0-{d2_12}"),
        manifest: m2.clone(),
        canonical_bytes: c2.clone(),
        sig_bytes: Vec::new(),
        manifest_digest: d2.clone(),
        signer_principal: String::new(),
        source_dir: rel2.clone(),
        apply_daemon: true,
        stage_only: false,
        wait_for_drain: false,
        if_idle: false,
        return_channel: String::new(),
        allow_downgrade: false,
        signers_path: String::new(),
        allow_dev_signers: None,
        tx_start_ms: clk.now_ms(),
        from_digest: String::new(),
        health_gate_ms: 15_000,
    };
    let _ = auto_rollback(
        &opts,
        &act.snapshot,
        &rel2,
        "v1.0.0",
        &tx,
        "v2.0.0-bad",
        Some(&before),
        sw_client_cli_core::error::CliError::new("SW_UPDATE_HEALTH_GATE_FAILED", "timed out"),
        clk.as_ref(),
    );
    assert_eq!(stop_count.load(Ordering::SeqCst), 1);
    assert_eq!(start_count.load(Ordering::SeqCst), 1);
    let receipt_line = fs::read_to_string(upgrade_receipts_path(home.path())).expect("receipt");
    let receipt: UpgradeReceipt = serde_json::from_str(receipt_line.trim()).expect("parse");
    assert_eq!(receipt.rollback_ok, Some(false));
    let ev_line = fs::read_to_string(upgrade_evidence_path(home.path())).expect("ev");
    let ev: UpgradeEvidence = serde_json::from_str(ev_line.trim()).expect("parse ev");
    assert!(!ev.rollback_ok);
    assert_eq!(fs::read_link(current_link(&root)).expect("cur"), rel1);
}
