//! Parity tests for batched single-snapshot observations and precomputed `/v1/status` bytes.
#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use anyhow::Result;
use common::{TestHarness, raw_http};
use jiff::Timestamp;
use serde_json::json;
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::protocol::{PROTOCOL_HEADER, release_status};
use sw_machined_core::wire::{
    ArtifactFileRecord, BackingIdentity, CaptureRestore, CleanRootRecord, CleanupRecord,
    DefineMachineRequest, DestructionReservationRecord, HostIdentityRecord, ImageTemplateRecord,
    LaunchAttempt, LaunchProcess, Machine, MachineCapture, MachineRetirement, MachineSpec,
    NetworkLeaseRecord, NetworkRequest, NetworkTopologyRecord, ResumeRecord, RootCheckpointRecord,
    RootDiskRecord, RootRestoreRecord, StoragePoolRecord, StorageRequest, SuspensionRecord,
};
use sw_machined_server::AppState;
use sw_machined_store::{LaunchBindings, MachineInputs};

fn ts(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn sha(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn define(h: &TestHarness, name: &str, uid: u32) -> Machine {
    h.store
        .define_machine(
            &DefineMachineRequest {
                request_id: format!("req-{name}"),
                spec: MachineSpec {
                    name: name.to_owned(),
                    cpus: 2,
                    memory_mib: 512,
                    disk_gib: 8,
                    image_sha256: h.image_sha.clone(),
                    kernel_sha256: h.kernel_sha.clone(),
                    vmm_sha256: h.vmm_sha.clone(),
                    ..MachineSpec::default()
                },
            },
            uid,
            &MachineInputs {
                architecture: std::env::consts::ARCH.to_owned(),
                guest_user: Some("forge".to_owned()),
                guest_protocol: 2,
                runtime_version: "1.9".to_owned(),
                kernel_release: "6.12".to_owned(),
            },
        )
        .unwrap()
        .machine
}

fn make_launch(
    machine_id: &str,
    uid: u32,
    id: &str,
    req: &str,
    stage: &str,
    desired: &str,
    at: &str,
) -> LaunchAttempt {
    LaunchAttempt {
        resume_generation_id: None,
        id: id.to_owned(),
        machine_id: machine_id.to_owned(),
        request_id: req.to_owned(),
        actor_uid: uid,
        mode: "cold".to_owned(),
        stage: stage.to_owned(),
        desired: desired.to_owned(),
        host_boot_id: "boot-1".to_owned(),
        plan: None,
        process: LaunchProcess::default(),
        forced_stop: false,
        stop_actor_uid: None,
        created_at: ts(at),
        updated_at: ts(at),
        error_code: (stage == "failed").then(|| "old-failure".to_owned()),
    }
}

fn make_cleanup(
    machine_id: &str,
    uid: u32,
    id: &str,
    req: &str,
    stage: &str,
    err: Option<&str>,
) -> CleanupRecord {
    CleanupRecord {
        id: id.to_owned(),
        machine_id: machine_id.to_owned(),
        actor_uid: uid,
        request_id: req.to_owned(),
        stage: stage.to_owned(),
        store: None,
        detail: None,
        error_code: err.map(str::to_owned),
        created_at: ts("2026-12-29T12:00:00Z"),
        updated_at: ts("2026-12-29T12:05:00Z"),
    }
}

fn make_checkpoint(
    id: &str,
    req: &str,
    uid: u32,
    machine: &Machine,
    root: &RootDiskRecord,
    at: &str,
    err: Option<&str>,
) -> RootCheckpointRecord {
    RootCheckpointRecord {
        id: id.to_owned(),
        request_id: req.to_owned(),
        actor_uid: uid,
        machine: machine.clone(),
        root: root.clone(),
        stage: "ready".to_owned(),
        snapshot_guid: Some(format!("guid-{id}")),
        created_at: ts(at),
        updated_at: ts(at),
        error_code: err.map(str::to_owned),
    }
}

#[tokio::test]
async fn precomputed_status_bytes_match_release_status() -> Result<()> {
    let h = TestHarness::start()?;
    let hdrs = [(PROTOCOL_HEADER, "1")];
    let r1 = raw_http(&h.socket, "GET", "/v1/status", &hdrs, None).await?;
    let r2 = raw_http(&h.socket, "GET", "/v1/status", &hdrs, None).await?;
    assert_eq!(r1.status, 200);
    assert_eq!(r2.status, 200);
    assert_eq!(r1.body, r2.body);
    assert_eq!(
        r1.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str()),
        Some("application/json")
    );
    assert_eq!(
        r1.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(PROTOCOL_HEADER))
            .map(|(_, v)| v.as_str()),
        Some("1")
    );

    let mut expected = release_status();
    expected.registry_id = Some(h.store.registry_identity().to_owned());
    let actual: serde_json::Value = serde_json::from_slice(&r1.body)?;
    assert_eq!(actual, serde_json::to_value(expected)?);

    h.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn bulk_observe_matches_observe_one_and_latest_row_wins() -> Result<()> {
    let h = TestHarness::start()?;
    h.seed_artifacts().await?;
    let uid = rustix::process::geteuid().as_raw();
    let state = AppState::new(
        Arc::clone(&h.store),
        Arc::clone(&h.drivers),
        h.state_dir.clone(),
    );

    // 1. Empty registry and unknown machine filter.
    assert!(state.observe_machines(None)?.machines.is_empty());
    assert!(
        state
            .observe_machines(Some(&random_hex_id()))?
            .machines
            .is_empty()
    );

    // 2. Seed shared storage pool, image template, and network topology.
    let pool_id = random_hex_id();
    h.store.upsert_storage_pool(&StoragePoolRecord {
        pool_name: Some("sw-pool".to_owned()),
        id: pool_id.clone(),
        request: StorageRequest {
            capacity_gib: 64,
            state_quota_gib: 8,
        },
        stage: "ready".to_owned(),
        backing: BackingIdentity::default(),
        guid: Some("pool-guid".to_owned()),
        datasets: Default::default(),
        actor_uid: uid,
        created_at: ts("2026-12-29T10:00:00Z"),
        updated_at: ts("2026-12-29T10:00:00Z"),
        error_code: None,
    })?;
    let tmpl_id = random_hex_id();
    h.store.upsert_image_template(&ImageTemplateRecord {
        id: tmpl_id.clone(),
        store_id: pool_id.clone(),
        image_sha256: h.image_sha.clone(),
        source: ArtifactFileRecord {
            path: "root.ext4".to_owned(),
            sha256: h.image_sha.clone(),
            bytes: 4096,
        },
        capacity_bytes: 8 << 30,
        stage: "ready".to_owned(),
        guid: Some("tmpl-guid".to_owned()),
        snapshot_guid: Some("tmpl-snap-guid".to_owned()),
        actor_uid: uid,
        created_at: ts("2026-12-29T10:01:00Z"),
        updated_at: ts("2026-12-29T10:01:00Z"),
        error_code: None,
    })?;
    let net_id = random_hex_id();
    h.store.upsert_network_topology(&NetworkTopologyRecord {
        id: net_id.clone(),
        spec: NetworkRequest {
            subnet: "10.99.0.0/24".to_owned(),
            mtu: 1500,
        },
        gateway: "10.99.0.1".to_owned(),
        bridge: "swbr0".to_owned(),
        bridge_mac: "02:00:00:00:00:01".to_owned(),
        bridge_index: 2,
        carrier_index: 3,
        host_boot_id: "boot-1".to_owned(),
        stage: "ready".to_owned(),
        actor_uid: uid,
        created_at: ts("2026-12-29T10:02:00Z"),
        updated_at: ts("2026-12-29T10:02:00Z"),
        error_code: None,
    })?;

    // 3. Machine A: all 16 secondary tables populated, with MULTIPLE historical rows per multi-row table.
    let vm_full = define(&h, "vm-full", uid);
    let root_a = RootDiskRecord {
        clone_source: None,
        id: random_hex_id(),
        machine_id: vm_full.id.clone(),
        store_id: pool_id.clone(),
        generation_id: None,
        template_id: tmpl_id.clone(),
        capacity_bytes: 8 << 30,
        stage: "ready".to_owned(),
        guid: Some("root-a-guid".to_owned()),
        origin_guid: "tmpl-snap-guid".to_owned(),
        actor_uid: uid,
        created_at: ts("2026-12-29T11:00:00Z"),
        updated_at: ts("2026-12-29T11:00:00Z"),
        error_code: None,
    };
    h.store.upsert_root_disk(&root_a)?;
    h.store.upsert_host_identity(
        &HostIdentityRecord {
            machine_id: vm_full.id.clone(),
            name: "sw-vm-full".to_owned(),
            uid: 50001,
            gid: 50001,
            stage: "ready".to_owned(),
            actor_uid: uid,
            created_at: ts("2026-12-29T11:01:00Z"),
            updated_at: ts("2026-12-29T11:01:00Z"),
            error_code: None,
        },
        true,
    )?;
    h.store.create_network_lease(&NetworkLeaseRecord {
        id: random_hex_id(),
        network_id: net_id.clone(),
        machine_id: vm_full.id.clone(),
        name: "vm-full".to_owned(),
        address: "10.99.0.10".to_owned(),
        mac: vm_full.mac.clone(),
        tap: "swtap10".to_owned(),
        tap_index: 10,
        uid: 50001,
        gid: 50001,
        host_boot_id: "boot-1".to_owned(),
        stage: "ready".to_owned(),
        actor_uid: uid,
        created_at: ts("2026-12-29T11:02:00Z"),
        updated_at: ts("2026-12-29T11:02:00Z"),
        error_code: None,
    })?;
    h.store
        .upsert_broker_channel(&vm_full.id, uid, "/tmp/sw-broker-full")?;

    // 2 launches (older ID lexicographically GREATER than newer ID to prove MAX(rowid) wins, not ORDER BY id!)
    let launch_old = make_launch(
        &vm_full.id,
        uid,
        &format!("ff{}", "0".repeat(30)),
        "launch-old",
        "failed",
        "stopped",
        "2026-12-29T11:10:00Z",
    );
    let launch_new = make_launch(
        &vm_full.id,
        uid,
        &format!("00{}", "1".repeat(30)),
        "launch-new",
        "stopped",
        "stopped",
        "2026-12-29T11:20:00Z",
    );
    let lb = LaunchBindings {
        root_id: Some(root_a.id.clone()),
        ..LaunchBindings::default()
    };
    h.store.create_launch_attempt(&launch_old, &lb)?;
    h.store.create_launch_attempt(&launch_new, &lb)?;

    // 2 checkpoints (older has higher ID)
    let cp_old = make_checkpoint(
        &format!("fe{}", "0".repeat(30)),
        "cp-old",
        uid,
        &vm_full,
        &root_a,
        "2026-12-29T11:21:00Z",
        Some("old-cp-err"),
    );
    let cp_new = make_checkpoint(
        &format!("01{}", "1".repeat(30)),
        "cp-new",
        uid,
        &vm_full,
        &root_a,
        "2026-12-29T11:22:00Z",
        None,
    );
    h.store.upsert_root_checkpoint(&cp_old)?;
    h.store.upsert_root_checkpoint(&cp_new)?;

    // 2 root_restores
    let cp_pres_1 = make_checkpoint(
        &random_hex_id(),
        "cp-pres-1",
        uid,
        &vm_full,
        &root_a,
        "2026-12-29T11:23:00Z",
        None,
    );
    let cp_pres_2 = make_checkpoint(
        &random_hex_id(),
        "cp-pres-2",
        uid,
        &vm_full,
        &root_a,
        "2026-12-29T11:24:00Z",
        None,
    );
    h.store.upsert_root_checkpoint(&cp_pres_1)?;
    h.store.upsert_root_checkpoint(&cp_pres_2)?;
    let rr_old = RootRestoreRecord {
        id: format!("fd{}", "0".repeat(30)),
        request_id: "rr-old".to_owned(),
        actor_uid: uid,
        machine: vm_full.clone(),
        root: root_a.clone(),
        source: cp_old.clone(),
        preservation_checkpoint_id: cp_pres_1.id.clone(),
        stage: "abandoned".to_owned(),
        scratch_guid: None,
        source_filesystem: CleanRootRecord {
            uuid: "uuid-1".to_owned(),
            bytes: 4096 * 1024,
            block_size: 4096,
            superblock_sha256: sha('d'),
        },
        copy: json!({}),
        created_at: ts("2026-12-29T11:25:00Z"),
        updated_at: ts("2026-12-29T11:25:00Z"),
        error_code: Some("rr-old-err".to_owned()),
    };
    let rr_new = RootRestoreRecord {
        id: format!("02{}", "1".repeat(30)),
        request_id: "rr-new".to_owned(),
        preservation_checkpoint_id: cp_pres_2.id.clone(),
        source: cp_new.clone(),
        stage: "ready".to_owned(),
        updated_at: ts("2026-12-29T11:26:00Z"),
        error_code: None,
        ..rr_old.clone()
    };
    h.store.upsert_root_restore(&rr_old)?;
    h.store.upsert_root_restore(&rr_new)?;

    // Ensure latest checkpoint row after pres checkpoints is cp_win so we assert it explicitly.
    let cp_win = make_checkpoint(
        &format!("03{}", "2".repeat(30)),
        "cp-win",
        uid,
        &vm_full,
        &root_a,
        "2026-12-29T11:27:00Z",
        None,
    );
    h.store.upsert_root_checkpoint(&cp_win)?;

    // 2 suspensions + memory captures + saved generations + 2 resumes
    let susp_old = SuspensionRecord {
        id: format!("fc{}", "0".repeat(30)),
        machine: vm_full.clone(),
        source: launch_old.clone(),
        actor_uid: uid,
        request_id: "susp-old".to_owned(),
        stage: "abandoned".to_owned(),
        capture_id: String::new(),
        checkpoint_request_id: "cp-s1".to_owned(),
        generation: None,
        error_code: Some("susp-err".to_owned()),
        error_detail: None,
        created_at: ts("2026-12-29T11:30:00Z"),
        updated_at: ts("2026-12-29T11:30:00Z"),
    };
    let susp_new = SuspensionRecord {
        id: format!("04{}", "1".repeat(30)),
        source: launch_new.clone(),
        request_id: "susp-new".to_owned(),
        stage: "ready".to_owned(),
        capture_id: "cap-mem-2".to_owned(),
        checkpoint_request_id: "cp-s2".to_owned(),
        error_code: None,
        updated_at: ts("2026-12-29T11:31:00Z"),
        ..susp_old.clone()
    };
    h.store.upsert_suspension(&susp_old, Some("released"))?;
    h.store.upsert_suspension(&susp_new, Some("released"))?;

    let cap_mem_1 = random_hex_id();
    let cap_mem_2 = random_hex_id();
    h.store.upsert_memory_capture(
        &cap_mem_1,
        &susp_old.id,
        &vm_full.id,
        "ready",
        &json!({"id": cap_mem_1}),
    )?;
    h.store.upsert_memory_capture(
        &cap_mem_2,
        &susp_new.id,
        &vm_full.id,
        "ready",
        &json!({"id": cap_mem_2}),
    )?;
    h.store.insert_saved_generation(
        &susp_old.id,
        &vm_full.id,
        Some(&cp_old.id),
        None,
        &cap_mem_1,
        &json!({}),
    )?;
    h.store.insert_saved_generation(
        &susp_new.id,
        &vm_full.id,
        Some(&cp_new.id),
        None,
        &cap_mem_2,
        &json!({}),
    )?;

    let resume_old = ResumeRecord {
        clock_required: false,
        clock: None,
        id: format!("fb{}", "0".repeat(30)),
        machine_id: vm_full.id.clone(),
        generation_id: susp_old.id.clone(),
        attempt_id: launch_old.id.clone(),
        actor_uid: uid,
        request_id: "res-old".to_owned(),
        stage: "planned".to_owned(),
        files: None,
        result: None,
        error_code: Some("res-old-err".to_owned()),
        error_detail: None,
        created_at: ts("2026-12-29T11:32:00Z"),
        updated_at: ts("2026-12-29T11:32:00Z"),
    };
    let resume_new = ResumeRecord {
        id: format!("05{}", "1".repeat(30)),
        generation_id: susp_new.id.clone(),
        attempt_id: launch_new.id.clone(),
        request_id: "res-new".to_owned(),
        stage: "ready".to_owned(),
        error_code: None,
        updated_at: ts("2026-12-29T11:33:00Z"),
        ..resume_old.clone()
    };
    h.store.upsert_resume(&resume_old)?;
    h.store.upsert_resume(&resume_new)?;

    // 2 capture_restores
    let cap_id = random_hex_id();
    h.store.upsert_machine_capture(&MachineCapture {
        id: cap_id.clone(),
        request_id: "mcap-1".to_owned(),
        actor_uid: uid,
        name: "snap-1".to_owned(),
        machine_id: vm_full.id.clone(),
        layout_id: None,
        generation_id: None,
        snapshots: vec![],
        stage: "ready".to_owned(),
        retire_request_id: None,
        review_sha256: None,
        error_code: None,
        created_at: ts("2026-12-29T11:40:00Z"),
        updated_at: ts("2026-12-29T11:40:00Z"),
    })?;
    let cr_old = CaptureRestore {
        id: format!("fa{}", "0".repeat(30)),
        request_id: "cr-old".to_owned(),
        actor_uid: uid,
        capture_id: cap_id.clone(),
        machine_id: vm_full.id.clone(),
        generation_id: String::new(),
        stage: "ready".to_owned(),
        rolled_back: 0,
        error_code: Some("cr-old-err".to_owned()),
        created_at: ts("2026-12-29T11:41:00Z"),
        updated_at: ts("2026-12-29T11:41:00Z"),
    };
    let cr_new = CaptureRestore {
        id: format!("06{}", "1".repeat(30)),
        request_id: "cr-new".to_owned(),
        stage: "ready".to_owned(),
        error_code: None,
        updated_at: ts("2026-12-29T11:42:00Z"),
        ..cr_old.clone()
    };
    h.store.upsert_capture_restore(&cr_old)?;
    h.store.upsert_capture_restore(&cr_new)?;

    // 2 destruction_reservations
    let dr_old = DestructionReservationRecord {
        disk_generations: vec![],
        data_volumes: vec![],
        id: format!("f9{}", "0".repeat(30)),
        request_id: "dr-old".to_owned(),
        actor_uid: uid,
        machine: vm_full.clone(),
        root: Some(root_a.clone()),
        identity: None,
        lease: None,
        attempt_ids: vec![],
        stage: "abandoned".to_owned(),
        abandon_actor_uid: Some(uid),
        created_at: ts("2026-12-29T11:50:00Z"),
        updated_at: ts("2026-12-29T11:50:00Z"),
    };
    let dr_new = DestructionReservationRecord {
        id: format!("07{}", "1".repeat(30)),
        request_id: "dr-new".to_owned(),
        stage: "held".to_owned(),
        abandon_actor_uid: None,
        updated_at: ts("2026-12-29T11:51:00Z"),
        ..dr_old.clone()
    };
    h.store.upsert_destruction_reservation(&dr_old)?;
    h.store.upsert_destruction_reservation(&dr_new)?;

    // 5 cleanup records on vm_full
    let proc_ret = make_cleanup(
        &vm_full.id,
        uid,
        &random_hex_id(),
        "c-proc-a",
        "inactive",
        None,
    );
    let file_cl = make_cleanup(
        &vm_full.id,
        uid,
        &random_hex_id(),
        "c-file-a",
        "ready",
        None,
    );
    let net_cl = make_cleanup(&vm_full.id, uid, &random_hex_id(), "c-net-a", "ready", None);
    let sto_cl = make_cleanup(
        &vm_full.id,
        uid,
        &random_hex_id(),
        "c-sto-a",
        "ready",
        Some("sto-warn"),
    );
    let acc_cl = make_cleanup(&vm_full.id, uid, &random_hex_id(), "c-acc-a", "ready", None);
    h.store.upsert_process_retirement(&proc_ret, &dr_new.id)?;
    h.store.upsert_file_cleanup(&file_cl, &proc_ret.id)?;
    h.store.upsert_network_cleanup(&net_cl, &file_cl.id)?;
    h.store.upsert_storage_cleanup(&sto_cl, &net_cl.id)?;
    h.store.upsert_account_cleanup(&acc_cl, &sto_cl.id)?;

    // 4. Machine B: retired with launch + full cleanup chain.
    let vm_retired = define(&h, "vm-retired", uid);
    let root_b = RootDiskRecord {
        id: random_hex_id(),
        machine_id: vm_retired.id.clone(),
        ..root_a.clone()
    };
    h.store.upsert_root_disk(&root_b)?;
    h.store.create_launch_attempt(
        &make_launch(
            &vm_retired.id,
            uid,
            &random_hex_id(),
            "launch-b",
            "stopped",
            "stopped",
            "2026-12-29T11:55:00Z",
        ),
        &LaunchBindings {
            root_id: Some(root_b.id.clone()),
            ..LaunchBindings::default()
        },
    )?;
    let dr_b = DestructionReservationRecord {
        id: random_hex_id(),
        request_id: "dr-b".to_owned(),
        machine: vm_retired.clone(),
        root: Some(root_b.clone()),
        stage: "held".to_owned(),
        ..dr_new.clone()
    };
    h.store.upsert_destruction_reservation(&dr_b)?;
    let proc_b = make_cleanup(
        &vm_retired.id,
        uid,
        &random_hex_id(),
        "c-proc-b",
        "inactive",
        None,
    );
    let file_b = make_cleanup(
        &vm_retired.id,
        uid,
        &random_hex_id(),
        "c-file-b",
        "ready",
        None,
    );
    let net_b = make_cleanup(
        &vm_retired.id,
        uid,
        &random_hex_id(),
        "c-net-b",
        "ready",
        None,
    );
    let sto_b = make_cleanup(
        &vm_retired.id,
        uid,
        &random_hex_id(),
        "c-sto-b",
        "ready",
        None,
    );
    let acc_b = make_cleanup(
        &vm_retired.id,
        uid,
        &random_hex_id(),
        "c-acc-b",
        "ready",
        None,
    );
    h.store.upsert_process_retirement(&proc_b, &dr_b.id)?;
    h.store.upsert_file_cleanup(&file_b, &proc_b.id)?;
    h.store.upsert_network_cleanup(&net_b, &file_b.id)?;
    h.store.upsert_storage_cleanup(&sto_b, &net_b.id)?;
    h.store.upsert_account_cleanup(&acc_b, &sto_b.id)?;
    h.store.insert_machine_retirement(&MachineRetirement {
        id: random_hex_id(),
        account_cleanup_id: acc_b.id.clone(),
        reservation_id: dr_b.id.clone(),
        machine: vm_retired.clone(),
        actor_uid: uid,
        request_id: "ret-b".to_owned(),
        retired_at: Some(ts("2026-12-29T12:10:00Z")),
    })?;

    // 5. Machine C: bare machine with no secondary rows.
    let vm_bare = define(&h, "vm-bare", uid);

    // Compare bulk observe_machines(None) vs observe_one for every machine.
    let bulk = state.observe_machines(None)?;
    assert_eq!(bulk.machines.len(), 3);
    for obs in &bulk.machines {
        let single = state.observe_one(&obs.machine)?;
        assert_eq!(
            obs, &single,
            "mismatch for machine {}",
            obs.machine.spec.name
        );
        let filtered = state.observe_machines(Some(&obs.machine.id))?;
        assert_eq!(filtered.machines.len(), 1);
        assert_eq!(obs, &filtered.machines[0]);
    }

    // Explicitly verify latest row (MAX(rowid)) won on every multi-row table for vm_full.
    let obs_a = bulk
        .machines
        .iter()
        .find(|o| o.machine.id == vm_full.id)
        .unwrap();
    assert_eq!(obs_a.attempt_id.as_deref(), Some(launch_new.id.as_str()));
    assert_eq!(obs_a.stage.as_deref(), Some("stopped"));
    assert_eq!(obs_a.error_code, None);
    assert_eq!(obs_a.address.as_deref(), Some("10.99.0.10"));
    assert_eq!(obs_a.broker_channel.as_deref(), Some("/tmp/sw-broker-full"));
    assert_eq!(
        obs_a.suspension.as_ref().map(|p| p.id.as_str()),
        Some(susp_new.id.as_str())
    );
    assert_eq!(
        obs_a
            .suspension
            .as_ref()
            .and_then(|p| p.capture_id.as_deref()),
        Some("cap-mem-2")
    );
    assert_eq!(
        obs_a.resume.as_ref().map(|p| p.id.as_str()),
        Some(resume_new.id.as_str())
    );
    assert_eq!(
        obs_a.capture_restore.as_ref().map(|p| p.id.as_str()),
        Some(cr_new.id.as_str())
    );
    assert_eq!(
        obs_a.root_checkpoint.as_ref().map(|p| p.id.as_str()),
        Some(cp_win.id.as_str())
    );
    assert_eq!(
        obs_a.root_restore.as_ref().map(|p| p.id.as_str()),
        Some(rr_new.id.as_str())
    );
    assert_eq!(
        obs_a
            .destruction_reservation
            .as_ref()
            .map(|p| p.id.as_str()),
        Some(dr_new.id.as_str())
    );
    assert_eq!(
        obs_a.process_retirement.as_ref().map(|p| p.id.as_str()),
        Some(proc_ret.id.as_str())
    );
    assert_eq!(
        obs_a.file_cleanup.as_ref().map(|p| p.id.as_str()),
        Some(file_cl.id.as_str())
    );
    assert_eq!(
        obs_a.network_cleanup.as_ref().map(|p| p.id.as_str()),
        Some(net_cl.id.as_str())
    );
    assert_eq!(
        obs_a
            .storage_cleanup
            .as_ref()
            .and_then(|p| p.error_code.as_deref()),
        Some("sto-warn")
    );
    assert_eq!(
        obs_a.account_cleanup.as_ref().map(|p| p.id.as_str()),
        Some(acc_cl.id.as_str())
    );

    let obs_b = bulk
        .machines
        .iter()
        .find(|o| o.machine.id == vm_retired.id)
        .unwrap();
    assert_eq!(obs_b.state, "destroyed");
    assert_eq!(obs_b.source, "registry");
    assert!(obs_b.retirement.is_some());

    let obs_c = bulk
        .machines
        .iter()
        .find(|o| o.machine.id == vm_bare.id)
        .unwrap();
    assert_eq!(obs_c.state, "stopped");
    assert!(obs_c.root_disk.is_none());
    assert!(obs_c.attempt_id.is_none());

    // Verify cached-statement launch list/page helpers across repeated calls.
    for _ in 0..3 {
        assert_eq!(h.store.list_launches(None)?.len(), 3);
        assert_eq!(h.store.list_launches(Some(&vm_full.id))?.len(), 2);
        let p1 = h.store.launches_page("", None, 2)?;
        assert_eq!(p1.attempts.len(), 2);
        let cursor = p1.next.expect("cursor for remaining launch");
        let p2 = h.store.launches_page(&cursor, None, 2)?;
        assert_eq!(p2.attempts.len(), 1);
        assert!(p2.next.is_none());
    }

    // Verify HTTP /v1/observations matches.
    let hdrs = [(PROTOCOL_HEADER, "1")];
    let http_all = raw_http(&h.socket, "GET", "/v1/observations", &hdrs, None).await?;
    assert_eq!(http_all.status, 200);
    let parsed_all: serde_json::Value = serde_json::from_slice(&http_all.body)?;
    assert_eq!(parsed_all["machines"].as_array().map(Vec::len), Some(3));

    let http_one = raw_http(
        &h.socket,
        "GET",
        &format!("/v1/observations?machine={}", vm_full.id),
        &hdrs,
        None,
    )
    .await?;
    assert_eq!(http_one.status, 200);
    let parsed_one: serde_json::Value = serde_json::from_slice(&http_one.body)?;
    assert_eq!(parsed_one["machines"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed_one["machines"][0]["attempt_id"], launch_new.id);

    h.shutdown().await?;
    Ok(())
}
