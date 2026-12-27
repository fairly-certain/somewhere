use std::sync::Arc;

use jiff::Timestamp;
use serde_json::json;
use sw_compute::InstanceId;
use sw_kernel_types::{CapabilityName, Effect, OperationId};
use sw_verb::snapshot::DirectCall;

use super::tests_support::{FakeWakeGuest, compose_wake, run_start, write_release_dir};
use crate::guest_release::UpgradeEvidence;
use crate::guest_versions::{GUEST_VERSIONS_FILENAME, GuestVersionRecord, GuestVersionsStore};

#[tokio::test]
async fn wake_converges_sleeping_vm_guestd_and_sw_and_updates_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let release_dir = dir.path().join("current");
    let versions_path = dir.path().join(GUEST_VERSIONS_FILENAME);
    let evidence_path = dir.path().join("evidence.jsonl");
    let roots = write_release_dir(&release_dir, "0.2.0", "bbbbbbb2222222");
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let expected_digest = crate::guest_wake::load_host_release(&release_dir, Some(&roots), ts)
        .expect("load release")
        .manifest_digest;
    let fc_id = InstanceId::new("fc").expect("id");
    let store_key = GuestVersionsStore::key(&fc_id, "firecracker/sleep1");

    // Seed sleeping VM record as lagging v1.
    let seeded = GuestVersionsStore::open(versions_path.clone()).expect("open");
    seeded
        .upsert(
            &store_key,
            GuestVersionRecord {
                guestd_version: Some("0.1.0".into()),
                guestd_commit: Some("aaaaaaa1111111".into()),
                guest_control_protocol: Some(1),
                guest_sw_commit: Some("aaaaaaa1111111".into()),
                guest_arch: Some("amd64".into()),
                observed_at: Some("2026-12-27T11:00:00Z".into()),
            },
        )
        .expect("seed");

    let held = Arc::new(FakeWakeGuest::new(
        "0.1.0",
        "aaaaaaa1111111",
        "0.2.0",
        "bbbbbbb2222222",
    ));
    let comp = compose_wake(
        held.clone(),
        release_dir,
        versions_path.clone(),
        evidence_path,
        Some(roots),
    );

    // Before wake: sleeping VM reports guest_update_pending = true and guest_update_available omitted.
    let obs_decl = comp
        .registry
        .get(&CapabilityName::new(crate::INVENTORY).expect("cap"))
        .expect("obs decl");
    let Effect::RepeatableRead(obs_h) = &obs_decl.effect else {
        panic!("repeatable read");
    };
    let obs_before = obs_h
        .execute(
            DirectCall::new(
                obs_decl,
                OperationId::from_parts(ts, 1),
                json!({"instance": "fc"}),
            )
            .expect("call")
            .call(),
        )
        .await
        .expect("obs before");
    let before_row = &obs_before.output["machines"][0];
    assert_eq!(before_row["observed"], "stopped");
    assert_eq!(before_row["guest_update_pending"], true);
    assert!(before_row.get("guest_update_available").is_none());

    // Start sleeping VM -> inline wake convergence upgrades sw FIRST, then sw-guestd.
    let start_receipt = run_start(&comp, ts, 2).await;
    assert_eq!(start_receipt.output["machine"]["state"], "running");
    assert_eq!(start_receipt.output["machine"]["guest_converged"], true);
    assert_eq!(
        start_receipt.output["machine"]["guest_upgrade_status"],
        "upgraded"
    );
    assert_eq!(start_receipt.output["machine"]["guestd_version"], "0.2.0");
    assert_eq!(
        start_receipt.output["machine"]["guestd_commit"],
        "bbbbbbb2222222"
    );
    assert_eq!(
        start_receipt.output["machine"]["guest_sw_commit"],
        "bbbbbbb2222222"
    );
    assert_eq!(
        start_receipt.output["machine"]["guest_manifest_digest"],
        expected_digest
    );
    assert_eq!(*held.guestd_version.lock().expect("lock"), "0.2.0");
    assert_eq!(*held.guestd_commit.lock().expect("lock"), "bbbbbbb2222222");
    assert_eq!(
        held.sw_commit.lock().expect("lock").as_deref(),
        Some("bbbbbbb2222222")
    );
    assert_eq!(
        *held.swap_calls.lock().expect("lock"),
        vec!["sw", "sw-guestd"]
    );

    // Reloaded store persists v2 and marks guest_update_pending = false.
    let reloaded = GuestVersionsStore::open(versions_path).expect("reload");
    let rec = reloaded.get(&store_key).expect("record");
    assert_eq!(rec.guestd_version.as_deref(), Some("0.2.0"));
    assert_eq!(rec.guestd_commit.as_deref(), Some("bbbbbbb2222222"));
    assert_eq!(rec.guest_sw_commit.as_deref(), Some("bbbbbbb2222222"));
    assert_eq!(rec.guest_arch.as_deref(), Some("amd64"));
    assert!(!rec.is_lagging(Some("0.2.0"), Some("bbbbbbb2222222")));

    let obs_after = obs_h
        .execute(
            DirectCall::new(
                obs_decl,
                OperationId::from_parts(ts, 3),
                json!({"instance": "fc"}),
            )
            .expect("call")
            .call(),
        )
        .await
        .expect("obs after");
    assert!(
        obs_after.output["machines"][0]
            .get("guest_update_pending")
            .is_none(),
        "guest_update_pending=false is omitted when serialized"
    );
    assert_eq!(
        obs_after.output["machines"][0]["guest_update_available"],
        false
    );

    // Subsequent wake when already up_to_date also emits guest_manifest_digest.
    let up_to_date = run_start(&comp, ts, 4).await;
    assert_eq!(
        up_to_date.output["machine"]["guest_upgrade_status"],
        "up_to_date"
    );
    assert_eq!(
        up_to_date.output["machine"]["guest_manifest_digest"],
        expected_digest
    );
}

#[tokio::test]
async fn wake_rolls_back_failing_v2_and_keeps_vm_reachable_on_v1() {
    let dir = tempfile::tempdir().expect("tempdir");
    let release_dir = dir.path().join("current");
    let versions_path = dir.path().join(GUEST_VERSIONS_FILENAME);
    let evidence_path = dir.path().join("evidence.jsonl");
    let roots = write_release_dir(&release_dir, "0.2.0", "bbbbbbb2222222");
    let fc_id = InstanceId::new("fc").expect("id");
    let store_key = GuestVersionsStore::key(&fc_id, "firecracker/sleep1");

    let held = Arc::new(FakeWakeGuest::new(
        "0.1.0",
        "aaaaaaa1111111",
        "0.2.0",
        "bbbbbbb2222222",
    ));
    *held.fail_post_swap_guestd.lock().expect("lock") = true;

    let comp = compose_wake(
        held.clone(),
        release_dir,
        versions_path.clone(),
        evidence_path.clone(),
        Some(roots),
    );
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let receipt = run_start(&comp, ts, 1).await;

    assert_eq!(receipt.output["machine"]["state"], "running");
    assert_eq!(receipt.output["machine"]["guest_converged"], false);
    assert_eq!(
        receipt.output["machine"]["guest_upgrade_status"],
        "rolled_back"
    );
    assert!(
        receipt.output["machine"]
            .get("guest_manifest_digest")
            .is_none(),
        "rolled_back wake must not emit guest_manifest_digest"
    );
    assert_eq!(*held.guestd_version.lock().expect("lock"), "0.1.0");
    assert_eq!(
        held.sw_commit.lock().expect("lock").as_deref(),
        Some("aaaaaaa1111111")
    );

    let rec = GuestVersionsStore::open(versions_path)
        .expect("reload")
        .get(&store_key)
        .expect("record");
    assert_eq!(rec.guestd_version.as_deref(), Some("0.1.0"));
    assert_eq!(rec.guest_sw_commit.as_deref(), Some("aaaaaaa1111111"));

    let raw_ev = std::fs::read_to_string(&evidence_path).expect("evidence");
    let pkt: UpgradeEvidence =
        serde_json::from_str(raw_ev.lines().last().expect("line")).expect("json");
    assert_eq!(pkt.kind, "guest.upgrade.rolled_back");
    assert_eq!(pkt.target.as_deref(), Some("firecracker/sleep1"));
    assert!(pkt.rollback_ok);
}

#[tokio::test]
async fn wake_refuses_tampered_host_binary_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let release_dir = dir.path().join("current");
    let versions_path = dir.path().join(GUEST_VERSIONS_FILENAME);
    let evidence_path = dir.path().join("evidence.jsonl");
    let roots = write_release_dir(&release_dir, "0.2.0", "bbbbbbb2222222");

    // Tamper with linux-amd64/sw-guestd so SHA-256 mismatches release-manifest.json.
    let bin_path = release_dir.join("linux-amd64/sw-guestd");
    let mut tampered = std::fs::read(&bin_path).expect("read");
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    std::fs::write(&bin_path, &tampered).expect("write tampered");

    let held = Arc::new(FakeWakeGuest::new(
        "0.1.0",
        "aaaaaaa1111111",
        "0.2.0",
        "bbbbbbb2222222",
    ));
    let comp = compose_wake(
        held.clone(),
        release_dir,
        versions_path,
        evidence_path,
        Some(roots),
    );
    let ts: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let receipt = run_start(&comp, ts, 1).await;

    assert_eq!(receipt.output["machine"]["guest_converged"], false);
    assert_eq!(receipt.output["machine"]["guest_upgrade_status"], "refused");
    assert!(
        receipt.output["machine"]
            .get("guest_manifest_digest")
            .is_none(),
        "refused wake must not emit guest_manifest_digest"
    );
    let detail = receipt.output["machine"]["guest_upgrade_detail"]
        .as_str()
        .unwrap_or("");
    assert!(
        detail.contains("SHA-256 mismatch"),
        "unexpected detail: {detail}"
    );
    assert!(
        held.swap_calls.lock().expect("lock").is_empty(),
        "tampered binary must never be streamed into the guest"
    );
    assert_eq!(*held.guestd_version.lock().expect("lock"), "0.1.0");
}
