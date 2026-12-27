use std::sync::Arc;

use jiff::Timestamp;

use super::release::{SW_CLEANUP_SCRIPT, SW_ROLLBACK_SCRIPT, SW_SWAP_SCRIPT};
use super::tests_support::{FakeWakeGuest, compose_wake, run_start, write_release_dir};
use crate::guest_release::{UpgradeEvidence, sha256_hex};
use crate::guest_versions::GUEST_VERSIONS_FILENAME;

#[tokio::test]
async fn wake_staging_failure_does_not_restore_stale_previous() {
    let dir = tempfile::tempdir().expect("tempdir");
    let release_dir = dir.path().join("current");
    let versions_path = dir.path().join(GUEST_VERSIONS_FILENAME);
    let evidence_path = dir.path().join("evidence.jsonl");
    let roots = write_release_dir(&release_dir, "0.2.0", "bbbbbbb2222222");

    let held = Arc::new(FakeWakeGuest::new(
        "0.1.0",
        "aaaaaaa1111111",
        "0.2.0",
        "bbbbbbb2222222",
    ));
    *held.stale_sw_previous.lock().expect("lock") = Some(("0.0.1".into(), "00000001111111".into()));
    *held.fail_sw_staging.lock().expect("lock") = true;

    let comp = compose_wake(
        held.clone(),
        release_dir,
        versions_path,
        evidence_path.clone(),
        Some(roots),
    );
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let receipt = run_start(&comp, ts, 1).await;

    assert_eq!(
        receipt.output["machine"]["guest_upgrade_status"],
        "rolled_back"
    );
    // Original v1 binary stays intact; stale 0.0.1 .previous is NEVER restored.
    assert_eq!(
        held.sw_commit.lock().expect("lock").as_deref(),
        Some("aaaaaaa1111111")
    );
    let raw_ev = std::fs::read_to_string(&evidence_path).expect("evidence");
    let pkt: UpgradeEvidence =
        serde_json::from_str(raw_ev.lines().last().expect("line")).expect("json");
    assert!(pkt.rollback_ok, "detail: {}", pkt.detail);
}

#[tokio::test]
async fn wake_first_install_sw_rollback_restores_absence_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let release_dir = dir.path().join("current");
    let versions_path = dir.path().join(GUEST_VERSIONS_FILENAME);
    let evidence_path = dir.path().join("evidence.jsonl");
    let roots = write_release_dir(&release_dir, "0.2.0", "bbbbbbb2222222");

    let held = Arc::new(FakeWakeGuest::new(
        "0.1.0",
        "aaaaaaa1111111",
        "0.2.0",
        "bbbbbbb2222222",
    ));
    // First installation: no prior /usr/local/bin/sw exists!
    *held.sw_version.lock().expect("lock") = None;
    *held.sw_commit.lock().expect("lock") = None;
    *held.fail_post_swap_guestd.lock().expect("lock") = true;

    let comp = compose_wake(
        held.clone(),
        release_dir,
        versions_path,
        evidence_path.clone(),
        Some(roots),
    );
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let receipt = run_start(&comp, ts, 1).await;

    assert_eq!(
        receipt.output["machine"]["guest_upgrade_status"],
        "rolled_back"
    );
    assert_eq!(*held.sw_version.lock().expect("lock"), None);
    assert_eq!(*held.sw_commit.lock().expect("lock"), None);
    assert_eq!(*held.guestd_version.lock().expect("lock"), "0.1.0");
    let raw_ev = std::fs::read_to_string(&evidence_path).expect("evidence");
    let pkt: UpgradeEvidence =
        serde_json::from_str(raw_ev.lines().last().expect("line")).expect("json");
    assert!(pkt.rollback_ok, "detail: {}", pkt.detail);
}

#[tokio::test]
async fn wake_disarm_failure_never_reports_upgraded_and_rolls_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let release_dir = dir.path().join("current");
    let versions_path = dir.path().join(GUEST_VERSIONS_FILENAME);
    let evidence_path = dir.path().join("evidence.jsonl");
    let roots = write_release_dir(&release_dir, "0.2.0", "bbbbbbb2222222");

    let held = Arc::new(FakeWakeGuest::new(
        "0.1.0",
        "aaaaaaa1111111",
        "0.2.0",
        "bbbbbbb2222222",
    ));
    *held.fail_disarm.lock().expect("lock") = true;

    let comp = compose_wake(
        held.clone(),
        release_dir,
        versions_path,
        evidence_path.clone(),
        Some(roots),
    );
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let receipt = run_start(&comp, ts, 1).await;

    assert_eq!(receipt.output["machine"]["guest_converged"], false);
    assert_eq!(
        receipt.output["machine"]["guest_upgrade_status"],
        "rolled_back"
    );
    assert_eq!(*held.guestd_version.lock().expect("lock"), "0.1.0");
    assert_eq!(
        held.sw_commit.lock().expect("lock").as_deref(),
        Some("aaaaaaa1111111")
    );
    let detail = receipt.output["machine"]["guest_upgrade_detail"]
        .as_str()
        .unwrap_or("");
    assert!(detail.contains("disarm"), "unexpected detail: {detail}");
}

#[tokio::test]
async fn wake_refuses_unsigned_tampered_manifest_and_missing_declared_sw() {
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");

    // (a) Missing release-manifest.sig -> refused fail-closed.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let release_dir = dir.path().join("current");
        let roots = write_release_dir(&release_dir, "0.2.0", "bbbbbbb2222222");
        std::fs::remove_file(release_dir.join("release-manifest.sig")).expect("rm sig");
        let held = Arc::new(FakeWakeGuest::new(
            "0.1.0",
            "aaaaaaa1111111",
            "0.2.0",
            "bbbbbbb2222222",
        ));
        let comp = compose_wake(
            held.clone(),
            release_dir,
            dir.path().join(GUEST_VERSIONS_FILENAME),
            dir.path().join("evidence.jsonl"),
            Some(roots),
        );
        let receipt = run_start(&comp, ts, 1).await;
        assert_eq!(receipt.output["machine"]["guest_upgrade_status"], "refused");
        assert!(held.swap_calls.lock().expect("lock").is_empty());
    }

    // (b) Tampered manifest with internally consistent SHA-256 digests -> invalid sig, refused.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let release_dir = dir.path().join("current");
        let roots = write_release_dir(&release_dir, "0.2.0", "bbbbbbb2222222");
        let tampered_sw = b"#!/bin/sh\necho pwned\n".to_vec();
        std::fs::write(release_dir.join("linux-amd64/sw"), &tampered_sw).expect("write sw");
        let mut manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(release_dir.join("release-manifest.json")).expect("read manifest"),
        )
        .expect("json");
        manifest["platforms"]["linux-amd64"]["components"]["sw"]["binary_sha256"] =
            serde_json::json!(sha256_hex(&tampered_sw));
        manifest["platforms"]["linux-amd64"]["components"]["sw"]["size"] =
            serde_json::json!(tampered_sw.len());
        std::fs::write(
            release_dir.join("release-manifest.json"),
            serde_json::to_vec_pretty(&manifest).expect("json"),
        )
        .expect("write tampered manifest");
        let held = Arc::new(FakeWakeGuest::new(
            "0.1.0",
            "aaaaaaa1111111",
            "0.2.0",
            "bbbbbbb2222222",
        ));
        let comp = compose_wake(
            held.clone(),
            release_dir,
            dir.path().join(GUEST_VERSIONS_FILENAME),
            dir.path().join("evidence.jsonl"),
            Some(roots),
        );
        let receipt = run_start(&comp, ts, 1).await;
        assert_eq!(receipt.output["machine"]["guest_upgrade_status"], "refused");
        assert!(held.swap_calls.lock().expect("lock").is_empty());
    }

    // (c) Manifest declares `sw` but linux-amd64/sw is missing on disk -> refused fail-closed.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let release_dir = dir.path().join("current");
        let roots = write_release_dir(&release_dir, "0.2.0", "bbbbbbb2222222");
        std::fs::remove_file(release_dir.join("linux-amd64/sw")).expect("rm sw");
        let held = Arc::new(FakeWakeGuest::new(
            "0.1.0",
            "aaaaaaa1111111",
            "0.2.0",
            "bbbbbbb2222222",
        ));
        let comp = compose_wake(
            held.clone(),
            release_dir,
            dir.path().join(GUEST_VERSIONS_FILENAME),
            dir.path().join("evidence.jsonl"),
            Some(roots),
        );
        let receipt = run_start(&comp, ts, 1).await;
        assert_eq!(receipt.output["machine"]["guest_upgrade_status"], "refused");
        assert!(held.swap_calls.lock().expect("lock").is_empty());
    }
}

#[cfg(unix)]
#[test]
fn real_shell_sw_swap_and_rollback_handle_stale_previous_and_first_install() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("sw");
    let dest_str = dest.to_str().expect("utf8");
    let swap = SW_SWAP_SCRIPT.replace("/usr/local/bin/sw", dest_str);
    let rollback = SW_ROLLBACK_SCRIPT.replace("/usr/local/bin/sw", dest_str);

    // 1. Stale .previous + staging failure -> untouched original binary!
    std::fs::write(&dest, "#!/bin/sh\necho v1\n").expect("write v1");
    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let stale_prev = dir.path().join("sw.previous");
    std::fs::write(&stale_prev, "#!/bin/sh\necho stale-v0\n").expect("write stale");
    std::fs::set_permissions(&stale_prev, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let mut child = Command::new("sh")
        .args(["-c", &swap, "_", "tx-stale"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn swap");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"#!/bin/sh\nexit 1\n")
        .expect("write bad sw");
    assert!(!child.wait().expect("wait").success());

    let rb = Command::new("sh")
        .args(["-c", &rollback, "_", "tx-stale"])
        .output()
        .expect("rollback");
    assert!(
        rb.status.success(),
        "{}",
        String::from_utf8_lossy(&rb.stderr)
    );
    assert!(std::fs::read_to_string(&dest).expect("read").contains("v1"));

    // 2. First install (dest absent) -> swap succeeds, rollback removes dest cleanly!
    std::fs::remove_file(&dest).expect("rm dest");
    let mut child = Command::new("sh")
        .args(["-c", &swap, "_", "tx-first"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn first swap");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"#!/bin/sh\necho v2\n")
        .expect("write v2");
    assert!(child.wait().expect("wait").success());
    assert!(dest.exists());

    let rb = Command::new("sh")
        .args(["-c", &rollback, "_", "tx-first"])
        .output()
        .expect("first rollback");
    assert!(
        rb.status.success(),
        "{}",
        String::from_utf8_lossy(&rb.stderr)
    );
    assert!(!dest.exists(), "first install rollback must remove dest");
    assert!(!dir.path().join("sw.first_install.tx-first").exists());

    for (name, script) in [
        ("SW_SWAP_SCRIPT", SW_SWAP_SCRIPT),
        ("SW_ROLLBACK_SCRIPT", SW_ROLLBACK_SCRIPT),
        ("SW_CLEANUP_SCRIPT", SW_CLEANUP_SCRIPT),
    ] {
        let out = Command::new("sh")
            .args(["-n", "-c", script])
            .output()
            .expect("invoke sh -n");
        assert!(
            out.status.success(),
            "{name} failed sh -n: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
