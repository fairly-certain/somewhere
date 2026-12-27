use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::InstanceId;
use sw_core::{Composer, Composition};
use sw_kernel_types::{CapabilityName, Effect, EffectError, OperationId, Receipt};
use sw_verb::snapshot::DirectCall;

use super::UPGRADE;
use super::tests::{
    FakeGuest, sign_manifest, synthetic_guestd_elf, test_instance, test_settings, test_signing_key,
};
use crate::guest_release::{RELEASE_NAMESPACE, UpgradeEvidence, sha256_hex};
use crate::guest_versions::{GUEST_VERSIONS_FILENAME, GuestVersionRecord, GuestVersionsStore};
use crate::{ContextOptions, DurabilityOptions, GuestUpgradeOptions, register_with_guest_upgrade};

fn compose_upgrade(held: Arc<FakeGuest>, guest_opts: &GuestUpgradeOptions) -> Composition {
    let mut composer = Composer::new();
    composer.instance(test_instance(held));
    register_with_guest_upgrade(
        &mut composer,
        &test_settings(),
        &ContextOptions::default(),
        guest_opts,
        &DurabilityOptions::default(),
    )
    .expect("register");
    composer.compose(1).expect("compose")
}

async fn exec_upgrade(
    comp: &Composition,
    ts: Timestamp,
    seq: u128,
    args: Value,
) -> Result<Receipt, EffectError> {
    let decl = comp
        .registry
        .get(&CapabilityName::new(UPGRADE).expect("cap"))
        .expect("decl");
    let Effect::IdempotentWrite(h) = &decl.effect else {
        panic!("idempotent write");
    };
    let call = DirectCall::new(decl, OperationId::from_parts(ts, seq), args).expect("call");
    h.execute(call.call()).await
}

fn signed_manifest(
    bin_bytes: &[u8],
    sw_bytes: Option<&[u8]>,
    version: &str,
    commit: &str,
) -> (String, String, String) {
    let (key, roots) = test_signing_key();
    let mut components = json!({
        "sw-guestd": {"binary": "sw-guestd", "binary_sha256": sha256_hex(bin_bytes), "size": bin_bytes.len()}
    });
    if let Some(sw) = sw_bytes {
        components["sw"] =
            json!({"binary": "sw", "binary_sha256": sha256_hex(sw), "size": sw.len()});
    }
    let manifest_raw = json!({
        "schema_version": 2,
        "version": version,
        "channel": "stable",
        "commit": commit,
        "platforms": {"linux-amd64": {"components": components}}
    })
    .to_string();
    let sig = sign_manifest(&key, &manifest_raw, RELEASE_NAMESPACE);
    (manifest_raw, sig, roots)
}

#[tokio::test]
async fn guest_upgrade_persists_new_commit_and_clears_stale_commit_without_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let versions_path = dir.path().join(GUEST_VERSIONS_FILENAME);
    let bin_bytes = synthetic_guestd_elf(62, b"somewhere:sw-guestd:protocol=1\0");
    let bin_path = dir.path().join("sw-guestd");
    std::fs::write(&bin_path, &bin_bytes).expect("write bin");
    let (manifest_raw, sig, roots) = signed_manifest(&bin_bytes, None, "0.2.0", "bbbbbbb2222222");

    let fc_id = InstanceId::new("fc").expect("id");
    let store_key = GuestVersionsStore::key(&fc_id, "firecracker/m1");
    let seeded = GuestVersionsStore::open(versions_path.clone()).expect("open");
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let guest_opts = GuestUpgradeOptions {
        guest_upgrade: true,
        target_guestd_version: Some("0.2.0".into()),
        guest_versions_path: Some(versions_path.clone()),
        ..Default::default()
    };

    for (seq, boot, post_commit, expected_commit) in [
        (1, "boot-1", Some("bbbbbbb2222222"), Some("bbbbbbb2222222")),
        (2, "boot-2", None, None),
    ] {
        seeded
            .upsert(
                &store_key,
                GuestVersionRecord {
                    guestd_version: Some("0.1.0".into()),
                    guestd_commit: Some("aaaaaaa1111111".into()),
                    ..Default::default()
                },
            )
            .expect("seed");
        let held = Arc::new(FakeGuest::with_commits(
            boot,
            "0.1.0",
            Some("aaaaaaa1111111"),
            "0.2.0",
            post_commit,
        ));
        // Manifest declares sw-guestd only; avoid reporting an unrelated lagging sw commit.
        *held.current_sw_commit.lock().expect("lock") = None;
        let comp = compose_upgrade(held, &guest_opts);
        exec_upgrade(
            &comp,
            ts,
            seq,
            json!({
                "machine": "firecracker/m1",
                "manifest_json": manifest_raw,
                "manifest_sig": sig,
                "trust_roots": roots,
                "binary": bin_path.display().to_string(),
                "health_timeout_ms": 20,
            }),
        )
        .await
        .expect("upgrade succeeds");

        let rec = GuestVersionsStore::open(versions_path.clone())
            .expect("reload")
            .get(&store_key)
            .expect("record");
        assert_eq!(rec.guestd_version.as_deref(), Some("0.2.0"));
        assert_eq!(rec.guestd_commit.as_deref(), expected_commit);
        assert!(!rec.is_lagging(Some("0.2.0"), Some("bbbbbbb2222222")));
        assert!(!rec.is_lagging(Some("0.2.0"), None));
    }
}

#[test]
fn all_guestd_swap_rollback_and_disarm_scripts_pass_sh_syntax() {
    for (name, script) in [
        ("SWAP_SCRIPT", super::SWAP_SCRIPT),
        ("ROLLBACK_SCRIPT", super::ROLLBACK_SCRIPT),
        ("DISARM_SCRIPT", super::DISARM_SCRIPT),
    ] {
        let out = std::process::Command::new("sh")
            .args(["-n", "-c", script])
            .output()
            .expect("invoke sh -n");
        assert!(
            out.status.success(),
            "{name} failed sh -n syntax check: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn rollback_reports_not_ok_when_sw_rollback_fails_or_post_rollback_probe_mismatches() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_bytes = synthetic_guestd_elf(62, b"somewhere:sw-guestd:protocol=1\0");
    let bin_path = dir.path().join("sw-guestd");
    std::fs::write(&bin_path, &bin_bytes).expect("write guestd");
    let sw_bytes = b"#!/bin/sh\necho sw 0.2.0\n";
    std::fs::write(dir.path().join("sw"), sw_bytes).expect("write sw");
    let (manifest_raw, sig, roots) =
        signed_manifest(&bin_bytes, Some(sw_bytes), "0.2.0", "bbbbbbb2222222");
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");

    // (a) sw rollback fails while guestd rollback succeeds -> rollback_ok == false.
    {
        let evidence_path = dir.path().join("ev-sw-fail.jsonl");
        let held = Arc::new(FakeGuest::with_commits(
            "boot-rb-1",
            "0.1.0",
            Some("aaaaaaa1111111"),
            "0.2.0",
            Some("bbbbbbb2222222"),
        ));
        *held.fail_post_swap.lock().expect("lock") = true;
        *held.fail_sw_rollback.lock().expect("lock") = true;
        let opts = GuestUpgradeOptions {
            guest_upgrade: true,
            target_guestd_version: Some("0.2.0".into()),
            evidence_path: Some(evidence_path.clone()),
            ..Default::default()
        };
        let comp = compose_upgrade(held, &opts);
        let err = exec_upgrade(
            &comp,
            ts,
            10,
            json!({
                "machine": "firecracker/m1",
                "manifest_json": manifest_raw,
                "manifest_sig": sig,
                "trust_roots": roots,
                "binary": bin_path.display().to_string(),
                "health_timeout_ms": 10,
            }),
        )
        .await
        .expect_err("must fail");
        assert!(
            err.message.contains("sw rollback failed"),
            "{}",
            err.message
        );
        let raw_ev = std::fs::read_to_string(&evidence_path).expect("ev");
        let pkt: UpgradeEvidence =
            serde_json::from_str(raw_ev.lines().last().expect("line")).expect("json");
        assert!(!pkt.rollback_ok, "{}", pkt.detail);
    }

    // (b) Both rollback scripts exit 0, but post-rollback probe still reports v2 -> rollback_ok == false.
    {
        let evidence_path = dir.path().join("ev-mismatch.jsonl");
        let versions_path = dir.path().join("gv-mismatch.json");
        let held = Arc::new(FakeGuest::with_commits(
            "boot-rb-2",
            "0.1.0",
            Some("aaaaaaa1111111"),
            "0.2.0",
            Some("bbbbbbb2222222"),
        ));
        *held.skip_guestd_rollback_effect.lock().expect("lock") = true;
        let opts = GuestUpgradeOptions {
            guest_upgrade: true,
            target_guestd_version: Some("0.2.0".into()),
            evidence_path: Some(evidence_path.clone()),
            guest_versions_path: Some(versions_path.clone()),
            ..Default::default()
        };
        let comp = compose_upgrade(held, &opts);
        let err = exec_upgrade(
            &comp,
            ts,
            11,
            json!({
                "machine": "firecracker/m1",
                "manifest_json": manifest_raw,
                "manifest_sig": sig,
                "trust_roots": roots,
                "binary": bin_path.display().to_string(),
                "target_version": "0.9.9",
                "health_timeout_ms": 10,
            }),
        )
        .await
        .expect_err("must fail");
        assert!(
            err.message.contains("post-rollback sw-guestd mismatch"),
            "{}",
            err.message
        );
        let raw_ev = std::fs::read_to_string(&evidence_path).expect("ev");
        let pkt: UpgradeEvidence =
            serde_json::from_str(raw_ev.lines().last().expect("line")).expect("json");
        assert!(!pkt.rollback_ok, "{}", pkt.detail);
        let key = GuestVersionsStore::key(&InstanceId::new("fc").expect("id"), "firecracker/m1");
        let rec = GuestVersionsStore::open(versions_path)
            .expect("reload")
            .get(&key)
            .expect("record");
        assert_eq!(rec.guestd_version.as_deref(), Some("0.2.0"));
    }
}

#[cfg(unix)]
#[test]
fn real_shell_disarm_verifies_marker_existence_and_tx_ownership() {
    use std::process::Command;

    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("sw-guestd");
    let marker = dir.path().join(".sw-guestd-upgrade.pending");
    let disarm = super::DISARM_SCRIPT
        .replace("/usr/local/libexec/sw-guestd", dest.to_str().expect("utf8"))
        .replace(
            "/tmp/.sw-guestd-upgrade.pending",
            marker.to_str().expect("utf8"),
        );

    // (a) Matching marker -> exits 0, removes marker and .prev.<tx_id>.
    let prev_ok = dir.path().join("sw-guestd.prev.tx-ok");
    std::fs::write(&prev_ok, "old").expect("write prev");
    std::fs::write(&marker, "30\ntx-ok\n").expect("write marker");
    let out = Command::new("sh")
        .args(["-c", &disarm, "_", "tx-ok"])
        .output()
        .expect("run disarm");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!marker.exists() && !prev_ok.exists());

    // (b) Missing marker (watchdog already fired) -> exits non-zero and preserves .prev.<tx_id>.
    let prev_gone = dir.path().join("sw-guestd.prev.tx-gone");
    std::fs::write(&prev_gone, "old").expect("write prev");
    let out = Command::new("sh")
        .args(["-c", &disarm, "_", "tx-gone"])
        .output()
        .expect("run disarm");
    assert!(!out.status.success());
    assert!(prev_gone.exists());

    // (c) Foreign tx_id on line 2 -> exits non-zero and preserves foreign marker and our .prev.
    let prev_mine = dir.path().join("sw-guestd.prev.tx-mine");
    std::fs::write(&prev_mine, "old").expect("write prev");
    std::fs::write(&marker, "30\ntx-other\n").expect("write foreign marker");
    let out = Command::new("sh")
        .args(["-c", &disarm, "_", "tx-mine"])
        .output()
        .expect("run disarm");
    assert!(!out.status.success());
    assert!(
        std::fs::read_to_string(&marker)
            .expect("read")
            .contains("tx-other")
    );
    assert!(prev_mine.exists());
}

#[tokio::test]
async fn guest_upgrade_fails_closed_when_manifest_declares_missing_sw_binary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_bytes = synthetic_guestd_elf(62, b"somewhere:sw-guestd:protocol=1\0");
    let bin_path = dir.path().join("sw-guestd");
    std::fs::write(&bin_path, &bin_bytes).expect("write guestd");
    let (manifest_raw, sig, roots) = signed_manifest(
        &bin_bytes,
        Some(b"#!/bin/sh\necho sw 0.2.0\n"),
        "0.2.0",
        "bbbbbbb2222222",
    );
    let held = Arc::new(FakeGuest::new("boot-nosw", "0.1.0", "0.2.0"));
    let opts = GuestUpgradeOptions {
        guest_upgrade: true,
        target_guestd_version: Some("0.2.0".into()),
        ..Default::default()
    };
    let comp = compose_upgrade(held.clone(), &opts);
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let err = exec_upgrade(
        &comp,
        ts,
        20,
        json!({
            "machine": "firecracker/m1",
            "manifest_json": manifest_raw,
            "manifest_sig": sig,
            "trust_roots": roots,
            "binary": bin_path.display().to_string(),
        }),
    )
    .await
    .expect_err("must refuse when declared sw binary is missing");
    assert!(
        err.message.contains("missing") && err.message.contains("sw"),
        "{}",
        err.message
    );
    assert_eq!(*held.guestd_swaps.lock().expect("lock"), 0);
}

#[tokio::test]
async fn guest_control_protocol_persists_reloads_and_exposes_on_machine_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let versions_path = dir.path().join(GUEST_VERSIONS_FILENAME);
    let bin_bytes = synthetic_guestd_elf(62, b"somewhere:sw-guestd:protocol=1\0");
    let bin_path = dir.path().join("sw-guestd");
    std::fs::write(&bin_path, &bin_bytes).expect("write bin");
    let (manifest_raw, sig, roots) = signed_manifest(&bin_bytes, None, "0.2.0", "bbbbbbb2222222");
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");

    let held = Arc::new(FakeGuest::with_commits(
        "boot-proto-2",
        "0.1.0",
        Some("aaaaaaa1111111"),
        "0.2.0",
        Some("bbbbbbb2222222"),
    ));
    *held.protocol.lock().expect("lock") = 2;
    let opts = GuestUpgradeOptions {
        guest_upgrade: true,
        target_guestd_version: Some("0.2.0".into()),
        guest_versions_path: Some(versions_path.clone()),
        ..Default::default()
    };
    let comp = compose_upgrade(held.clone(), &opts);
    exec_upgrade(
        &comp,
        ts,
        30,
        json!({
            "machine": "firecracker/m1",
            "manifest_json": manifest_raw,
            "manifest_sig": sig,
            "trust_roots": roots,
            "binary": bin_path.display().to_string(),
            "health_timeout_ms": 20,
        }),
    )
    .await
    .expect("upgrade succeeds");

    let key_str = GuestVersionsStore::key(&InstanceId::new("fc").expect("id"), "firecracker/m1");
    let rec = GuestVersionsStore::open(versions_path)
        .expect("reload")
        .get(&key_str)
        .expect("record");
    assert_eq!(rec.guest_control_protocol, Some(2));

    let restarted = compose_upgrade(held, &opts);
    let obs_decl = restarted
        .registry
        .get(&CapabilityName::new(crate::INVENTORY).expect("cap"))
        .expect("obs decl");
    let Effect::RepeatableRead(obs_h) = &obs_decl.effect else {
        panic!("repeatable read");
    };
    let obs_out = obs_h
        .execute(
            DirectCall::new(
                obs_decl,
                OperationId::from_parts(ts, 31),
                json!({"instance": "fc"}),
            )
            .expect("call")
            .call(),
        )
        .await
        .expect("observe");
    assert_eq!(
        obs_out.output["machines"][0]["guest_control_protocol"],
        json!(2)
    );
}

#[tokio::test]
async fn rollback_rejects_spurious_restored_commit_and_clears_stale_sw_commit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let versions_path = dir.path().join(GUEST_VERSIONS_FILENAME);
    let evidence_path = dir.path().join("evidence.jsonl");
    let bin_bytes = synthetic_guestd_elf(62, b"somewhere:sw-guestd:protocol=1\0");
    let sw_bytes = b"#!/bin/sh\necho sw\n".to_vec();
    let bin_path = dir.path().join("sw-guestd");
    std::fs::write(&bin_path, &bin_bytes).expect("write bin");
    std::fs::write(dir.path().join("sw"), &sw_bytes).expect("write sw");
    let (manifest_raw, sig, roots) =
        signed_manifest(&bin_bytes, Some(&sw_bytes), "0.2.0", "bbbbbbb2222222");

    // Seed stale guest_sw_commit in guest-versions.json; pre-swap probe has NO commits on either binary.
    let key_str = GuestVersionsStore::key(&InstanceId::new("fc").expect("id"), "firecracker/m1");
    GuestVersionsStore::open(versions_path.clone())
        .expect("open")
        .upsert(
            &key_str,
            GuestVersionRecord {
                guestd_version: Some("0.1.0".into()),
                guestd_commit: None,
                guest_sw_commit: Some("stale9999999".into()),
                guest_arch: Some("amd64".into()),
                guest_control_protocol: Some(1),
                observed_at: Some("2026-12-27T11:00:00Z".into()),
            },
        )
        .expect("seed");

    let held = Arc::new(FakeGuest::with_commits(
        "boot-spurious",
        "0.1.0",
        None,
        "0.2.0",
        Some("bbbbbbb2222222"),
    ));
    // Simulate rollback restoring v0.1.0 with an unexpected commit when original commit was None.
    *held.rollback_restored_commit.lock().expect("lock") = Some(Some("spurious12345".into()));
    *held.fail_post_swap.lock().expect("lock") = true;

    let opts = GuestUpgradeOptions {
        guest_upgrade: true,
        target_guestd_version: Some("0.2.0".into()),
        evidence_path: Some(evidence_path.clone()),
        guest_versions_path: Some(versions_path.clone()),
        ..Default::default()
    };
    let comp = compose_upgrade(held, &opts);
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let err = exec_upgrade(
        &comp,
        ts,
        40,
        json!({
            "machine": "firecracker/m1",
            "manifest_json": manifest_raw,
            "manifest_sig": sig,
            "trust_roots": roots,
            "binary": bin_path.display().to_string(),
            "health_timeout_ms": 20,
        }),
    )
    .await
    .expect_err("rollback must fail upgrade");
    assert_eq!(err.reason.as_str(), "SW_MACHINE_GUEST_UNREACHABLE");

    let raw = std::fs::read_to_string(&evidence_path).expect("evidence");
    let pkt: UpgradeEvidence =
        serde_json::from_str(raw.lines().last().expect("line")).expect("json");
    assert!(
        !pkt.rollback_ok,
        "spurious restored commit when original was None must set rollback_ok=false"
    );
    let reloaded = GuestVersionsStore::open(versions_path)
        .expect("reload")
        .get(&key_str)
        .expect("record");
    assert_eq!(
        reloaded.guest_sw_commit, None,
        "full post-rollback probe with no sw must clear stale guest_sw_commit"
    );
}
