//! Drives `sw-machined-server` end-to-end against `sw_provider_firecracker::wire::*`.

mod common;

use std::os::unix::fs::PermissionsExt as _;

use anyhow::Result;
use common::{TestHarness, raw_http};
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::protocol::{PROTOCOL_HEADER, REGISTRY_SCHEMA, RELEASE_CAPABILITIES};
use sw_machined_core::wire::{
    BaseCampaignRecord, BaseGenerationRecord, BasePublication, BasePublicationRequest,
    DefineMachineRequest, MachineSpec,
};
use sw_provider_firecracker::wire::{
    CaptureRequest, CloneRequest, DestroyRequest, GenerationCloneExt as _, PublicationCloneRequest,
    RestoreRequest, RetireRequest, StatusExt as _,
};

#[tokio::test]
async fn firecracker_client_full_lifecycle_and_captures() -> Result<()> {
    let h = TestHarness::start()?;
    h.seed_artifacts().await?;
    let rt = h.runtime_client();

    // 1. Status verifies protocol 1, schema 72, all 75 caps, 32-hex registry_id.
    let status = rt.known().await?;
    assert_eq!(status.protocol, 1);
    assert_eq!(status.registry_schema, REGISTRY_SCHEMA);
    assert_eq!(status.capabilities.len(), RELEASE_CAPABILITIES.len());
    let reg_id = status.registry_id.as_deref().unwrap_or("");
    assert_eq!(reg_id.len(), 32);
    assert!(status.missing().is_empty());
    assert!(status.captures().is_ok());
    assert!(status.brokers());

    // 2. Define/create machine via POST /v1/machines/create.
    let def_req = DefineMachineRequest {
        request_id: random_hex_id(),
        spec: MachineSpec {
            name: "alpha-vm".to_owned(),
            cpus: 2,
            memory_mib: 1024,
            disk_gib: 16,
            image_sha256: h.image_sha.clone(),
            kernel_sha256: h.kernel_sha.clone(),
            vmm_sha256: h.vmm_sha.clone(),
            ..MachineSpec::default()
        },
    };
    let created_resp = raw_http(
        &h.socket,
        "POST",
        "/v1/machines/create",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&def_req)?),
    )
    .await?;
    assert_eq!(created_resp.status, 200);
    let created_val: serde_json::Value = serde_json::from_slice(&created_resp.body)?;
    let machine_id = created_val["machine"]["id"].as_str().unwrap().to_owned();
    let launch_val = &created_val["launch"];
    assert_eq!(launch_val["stage"], "running");
    assert_eq!(launch_val["mode"], "machine");
    assert_eq!(launch_val["plan"]["review_id"], launch_val["id"]);
    assert_eq!(launch_val["process"]["control_ready"], true);

    // Stop, then start machine explicitly and verify idempotency.
    let _ = rt.stop(&machine_id, false).await?;
    let start_req_id = random_hex_id();
    let launch = rt.start(&machine_id, &start_req_id).await?;
    assert_eq!(launch.machine_id, machine_id);
    assert_eq!(launch.request_id, start_req_id);
    assert_eq!(
        h.store.get_launch_attempt(&launch.id)?.unwrap().mode,
        "machine"
    );
    assert_eq!(launch.stage, "running");
    assert!(launch.process.control_ready);
    assert!(launch.booted());

    let replay = rt.start(&machine_id, &start_req_id).await?;
    assert_eq!(replay.id, launch.id);

    // 4. observations() and observation(id).
    let obs_all = rt.observations().await?;
    assert_eq!(obs_all.machines.len(), 1);
    assert_eq!(obs_all.machines[0].state, "running");
    assert!(obs_all.machines[0].control_ready);

    let obs_one = rt.observation(&machine_id).await?.unwrap();
    assert_eq!(obs_one.machine.id, machine_id);
    assert_eq!(obs_one.attempt_id.as_deref(), Some(launch.id.as_str()));

    // 5. launch(request_id) pagination finds our launch and reports None for unknown request.
    let (found, through) = rt.launch(&start_req_id).await?;
    assert!(through >= 1);
    assert_eq!(found.unwrap().id, launch.id);
    let (missing, _) = rt.launch(&random_hex_id()).await?;
    assert!(missing.is_none());

    // 6. Stop machine (second stop returns launch: None).
    let stopped = rt.stop(&machine_id, false).await?;
    assert_eq!(stopped.machine_id, machine_id);
    assert_eq!(stopped.launch.unwrap().stage, "stopped");
    let already = rt.stop(&machine_id, false).await?;
    assert!(already.launch.is_none());

    // 7. Capture stopped machine and list captures.
    let cap_req_id = random_hex_id();
    let cap = rt
        .capture(
            &machine_id,
            &CaptureRequest {
                request_id: cap_req_id,
                name: "snap-1".to_owned(),
            },
        )
        .await?;
    assert_eq!(cap.stage, "ready");
    let gen_id = cap.generation_id.clone().unwrap();
    let caps = rt.captures().await?;
    assert_eq!(caps.len(), 1);
    assert_eq!(caps[0].id, cap.id);

    // 8. Clone from capture's generation and list generation_clones.
    let clone_req_id = random_hex_id();
    let clone = rt
        .clone_generation(&CloneRequest {
            request_id: clone_req_id,
            generation_id: gen_id.clone(),
            name: "alpha-clone".to_owned(),
            cpus: 2,
            memory_mib: 1024,
        })
        .await?;
    assert!(clone.is_settled());
    assert_eq!(clone.source.id, gen_id);
    let clones = rt.generation_clones().await?;
    assert_eq!(clones.len(), 1);

    // 9. Restore stopped machine in place and list capture_restores.
    let restore_req_id = random_hex_id();
    let restore = rt
        .restore(
            &cap.id,
            &RestoreRequest {
                request_id: restore_req_id,
                machine_id: machine_id.clone(),
            },
        )
        .await?;
    assert_eq!(restore.stage, "ready");
    let restores = rt.capture_restores().await?;
    assert_eq!(restores.len(), 1);

    // 10. Retire is refused while the unretired clone references the generation.
    let retire_err = rt
        .retire(
            &cap.id,
            &RetireRequest {
                request_id: random_hex_id(),
            },
        )
        .await
        .expect_err("retire must refuse while clone is live");
    assert!(retire_err.to_string().contains("capture-retained"));

    // Destroy clone, then retire succeeds.
    let destroyed_clone = rt
        .destroy(
            &clone.machine.id,
            &DestroyRequest {
                request_id: random_hex_id(),
                force: false,
            },
        )
        .await?;
    assert_eq!(destroyed_clone.retirement.machine.id, clone.machine.id);

    let retired = rt
        .retire(
            &cap.id,
            &RetireRequest {
                request_id: random_hex_id(),
            },
        )
        .await?;
    assert_eq!(retired.stage, "retired");
    assert!(
        h.store
            .get_machine_capture(&retired.id)?
            .unwrap()
            .review_sha256
            .as_deref()
            .is_some_and(|s| s.len() == 64)
    );

    // 11. Bind valid owner-only broker channel directory.
    let chan_dir = h._tmp.path().join("broker-chan");
    std::fs::create_dir(&chan_dir)?;
    std::fs::set_permissions(&chan_dir, std::fs::Permissions::from_mode(0o700))?;
    let bound = rt
        .bind_channel(&machine_id, chan_dir.to_str().unwrap())
        .await?;
    assert_eq!(bound["directory"].as_str(), chan_dir.to_str());
    let obs_bound = rt.observation(&machine_id).await?.unwrap();
    assert_eq!(obs_bound.broker_channel.as_deref(), chan_dir.to_str());

    // 12. Destroy source machine.
    let receipt = rt
        .destroy(
            &machine_id,
            &DestroyRequest {
                request_id: random_hex_id(),
                force: false,
            },
        )
        .await?;
    assert_eq!(receipt.retirement.machine.id, machine_id);

    h.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn firecracker_client_application_base_and_clone_publication() -> Result<()> {
    let h = TestHarness::start()?;
    h.seed_artifacts().await?;
    let rt = h.runtime_client();

    let empty_head = rt.application_base().await?;
    assert!(empty_head.publication.is_none());

    let def_req = DefineMachineRequest {
        request_id: random_hex_id(),
        spec: MachineSpec {
            name: "base-src".to_owned(),
            cpus: 2,
            memory_mib: 1024,
            disk_gib: 16,
            image_sha256: h.image_sha.clone(),
            kernel_sha256: h.kernel_sha.clone(),
            vmm_sha256: h.vmm_sha.clone(),
            ..MachineSpec::default()
        },
    };
    let created = raw_http(
        &h.socket,
        "POST",
        "/v1/machines/create",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&def_req)?),
    )
    .await?;
    let src_id = serde_json::from_slice::<serde_json::Value>(&created.body)?["machine"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let launch = rt.start(&src_id, &random_hex_id()).await?;
    let _ = rt.stop(&src_id, false).await?;

    let now = h.clock.now();
    let actor = rustix::process::geteuid().as_raw();
    let src_machine = h.store.get_machine(&src_id)?.unwrap();
    let src_root = h.store.get_root_disk_for_machine(&src_id)?.unwrap();
    let layout = h.store.get_machine_storage_head(&src_id)?.unwrap();

    // Seed the trigger-verified schema-72 builder_storage -> seal -> capture -> candidate chain.
    let builder_id = random_hex_id();
    let builder = sw_machined_core::wire::BuilderStorageRecord {
        id: builder_id.clone(),
        machine: src_machine.clone(),
        store_id: src_root.store_id.clone(),
        actor_uid: actor,
        request_id: random_hex_id(),
        request: None,
        volume_ids: vec![src_root.id.clone()],
        filesystems: Vec::new(),
        root: Some(src_root.clone()),
        data: Vec::new(),
        layout: Some(layout.clone()),
        boots: Vec::new(),
        recipe_sha256: sw_machined_core::fs::sha256_hex(b"recipe"),
        stage: "ready".to_owned(),
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    h.store
        .upsert_builder_storage(&builder, &layout.id, &builder.recipe_sha256, &[])?;

    let res_id = random_hex_id();
    let seal_res = sw_machined_core::wire::BuilderSealReservationRecord {
        storage: None,
        id: res_id.clone(),
        request_id: random_hex_id(),
        actor_uid: actor,
        machine: src_machine.clone(),
        root: src_root.clone(),
        attempt_id: launch.id.clone(),
        host_boot_id: "00000000-0000-0000-0000-000000000001".to_owned(),
        guest_boot_id: "boot-1".to_owned(),
        invocation_id: launch.id.clone(),
        stage: "held".to_owned(),
        abandon_actor_uid: None,
        created_at: now,
        updated_at: now,
    };
    h.store.upsert_builder_seal_reservation(&seal_res)?;

    h.store.insert_builder_seal_storage(
        &res_id,
        &builder_id,
        &layout.id,
        &serde_json::json!({
            "builder_id": builder_id,
            "layout_id": layout.id,
        }),
    )?;

    let prep = sw_machined_core::wire::BuilderSealPreparationRecord {
        storage: None,
        application: None,
        reservation_id: res_id.clone(),
        binding: serde_json::json!({}),
        actor_uid: actor,
        stage: "prepared".to_owned(),
        receipt: None,
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    h.store.upsert_builder_seal_preparation(&prep)?;

    let gen_id = random_hex_id();
    let mut disk_gen = sw_machined_core::wire::DiskGenerationRecord {
        seal_id: Some(res_id.clone()),
        suspension_id: None,
        id: gen_id.clone(),
        machine: src_machine.clone(),
        layout: layout.clone(),
        actor_uid: actor,
        request_id: random_hex_id(),
        stage: "planned".to_owned(),
        snapshots: Vec::new(),
        error_code: None,
        created_at: now,
        updated_at: now,
    };
    h.store.upsert_disk_generation(&disk_gen, &[])?;

    let mut seal_cap = sw_machined_core::wire::BuilderSealCaptureRecord {
        complete: None,
        reservation_id: res_id.clone(),
        checkpoint_id: None,
        binding: serde_json::json!({}),
        exit: sw_machined_core::wire::ExitStatusRecord {
            attempt_id: launch.id.clone(),
            machine_id: src_id.clone(),
            available: false,
            host_boot_id: None,
            invocation_id: None,
            result: None,
            code: None,
            status: None,
        },
        filesystem: None,
        actor_uid: actor,
        stage: "planned".to_owned(),
        created_at: now,
        updated_at: now,
    };
    h.store
        .upsert_builder_seal_capture(&seal_cap, Some(&gen_id))?;

    let snap_id = random_hex_id();
    let snap_guid = h.drivers.storage.snapshot_zvol(
        sw_machined_drivers::DEFAULT_STORAGE_POOL,
        &format!(
            "{}/machines/{}",
            sw_machined_drivers::DEFAULT_STORAGE_POOL,
            src_root.id
        ),
        &snap_id,
    )?;
    let gen_members = vec![sw_machined_store::DiskGenerationMemberRow {
        id: snap_id.clone(),
        generation_id: gen_id.clone(),
        machine_id: src_id.clone(),
        layout_id: layout.id.clone(),
        position: 0,
        snapshot_guid: Some(snap_guid.clone()),
    }];
    disk_gen.snapshots = vec![sw_machined_core::wire::VolumeCheckpoint {
        id: snap_id,
        guid: Some(snap_guid),
    }];
    disk_gen.stage = "ready".to_owned();
    h.store.upsert_disk_generation(&disk_gen, &gen_members)?;
    seal_cap.stage = "captured".to_owned();
    h.store
        .upsert_builder_seal_capture(&seal_cap, Some(&gen_id))?;

    let candidate_id = random_hex_id();
    let candidate = BaseGenerationRecord {
        disk_generation_id: Some(gen_id.clone()),
        storage_sha256: Some(sw_machined_core::fs::sha256_hex(b"storage")),
        snapshot_set_sha256: Some(sw_machined_core::fs::sha256_hex(b"snaps")),
        id: candidate_id.clone(),
        capture_id: res_id.clone(),
        checkpoint_id: None,
        snapshot_guid: None,
        actor_uid: actor,
        request_id: random_hex_id(),
        created_at: now,
    };
    h.store.insert_base_generation(&candidate)?;

    let plan_id = random_hex_id();
    let plan = sw_machined_core::wire::BaseVerificationRecord {
        gate: Some("local-gate-v1".to_owned()),
        storage_layout_id: Some(disk_gen.layout.id.clone()),
        id: plan_id.clone(),
        source: candidate.clone(),
        source_machine: src_machine.clone(),
        sealing_sha256: sw_machined_core::fs::sha256_hex(b"seal"),
        data_result_sha256: sw_machined_core::fs::sha256_hex(b"data"),
        clones: vec![sw_machined_core::wire::BaseVerificationClone {
            storage: None,
            machine: src_machine,
            root: src_root,
        }],
        actor_uid: actor,
        request_id: random_hex_id(),
        stage: "planned".to_owned(),
        created_at: now,
        updated_at: now,
    };
    h.store.upsert_base_verification(&plan)?;

    let campaign_id = random_hex_id();
    let campaign = BaseCampaignRecord {
        gate: Some("local-gate-v1".to_owned()),
        id: campaign_id.clone(),
        plan_id,
        candidate_id: candidate_id.clone(),
        storage_layout_id: disk_gen.layout.id.clone(),
        plan_sha256: sw_machined_core::fs::sha256_hex(b"plan"),
        snapshot_set_sha256: sw_machined_core::fs::sha256_hex(b"snaps"),
        members: Vec::new(),
        actor_uid: actor,
        request_id: random_hex_id(),
        checked_at: now,
    };
    h.store.insert_base_campaign(&campaign, None)?;

    let pub_id = random_hex_id();
    let pub_req = BasePublicationRequest {
        request_id: random_hex_id(),
        candidate_id: candidate_id.clone(),
        campaign_id: campaign_id.clone(),
        expected_publication_id: None,
    };
    let publication = BasePublication {
        gate: Some("local-gate-v1".to_owned()),
        id: pub_id.clone(),
        request: Some(pub_req.clone()),
        policy: "local-gate-v1".to_owned(),
        actor_uid: actor,
        published_at: Some(now),
    };
    h.store.publish_application_base(
        &publication,
        &candidate_id,
        &campaign_id,
        None,
        &pub_req.request_id,
    )?;

    let head = rt.application_base().await?;
    assert_eq!(head.publication.unwrap().id, pub_id);

    let clone = rt
        .clone_publication(&PublicationCloneRequest {
            publication_id: pub_id.clone(),
            request_id: random_hex_id(),
            name: "pub-clone".to_owned(),
            cpus: 2,
            memory_mib: 1024,
        })
        .await?;
    assert_eq!(clone.publication(), Some(pub_id.as_str()));
    assert_eq!(clone.candidate_id.as_deref(), Some(candidate_id.as_str()));
    assert!(clone.is_settled());

    h.shutdown().await?;
    Ok(())
}
