//! Round-trip tests for builders, seals, candidates, local-gate verification, publications, and public builds.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "integration tests use temp files and unwrap directly"
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::json;
use sw_compute::SystemClock;
use sw_machined_core::wire::{
    ArtifactDescription, ArtifactFileRecord, BackingIdentity, BaseCampaignMember,
    BaseCampaignRecord, BaseGenerationRecord, BaseInspectionRecord, BaseProbeChallengeRecord,
    BaseProbeRecord, BasePublication, BaseVerificationBootRecord, BaseVerificationClone,
    BaseVerificationRecord, BaseVerificationReleaseRecord, BuilderSealCaptureRecord,
    BuilderSealPreparationRecord, BuilderSealReservationRecord, BuilderStorageRecord,
    DefineMachineRequest, DiskGenerationRecord, ExitStatusRecord, GuestInstanceBinding,
    GuestInstanceIdentity, ImageTemplateRecord, LaunchAttempt, LaunchProcess, MachineSpec,
    PersistentStorageRecord, PublicBaseBuildRecord, PublicBaseDataRecord, RootDiskRecord,
    StorageLayoutMemberRecord, StorageLayoutRecord, StoragePoolRecord, StorageRequest,
    VolumeCheckpoint,
};
use sw_machined_store::{
    DiskGenerationMemberRow, LaunchBindings, LayoutMemberRow, MachineInputs,
    PublicBaseBuildFileRow, RegistryStore,
};

fn ts() -> Timestamp {
    "2026-12-29T12:00:00Z".parse().unwrap()
}

fn sha(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn hex_id(ch: char) -> String {
    std::iter::repeat_n(ch, 32).collect()
}

fn mk_launch(id: String, mid: String, req: &str) -> LaunchAttempt {
    LaunchAttempt {
        resume_generation_id: None,
        id,
        machine_id: mid,
        request_id: req.to_owned(),
        actor_uid: 1000,
        mode: "cold".to_owned(),
        stage: "stopped".to_owned(),
        desired: "stopped".to_owned(),
        host_boot_id: "boot-1".to_owned(),
        plan: None,
        process: LaunchProcess::default(),
        forced_stop: false,
        stop_actor_uid: None,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    }
}

fn mk_root(id: String, mid: String, pool: &str, tpl: &str, guid: &str) -> RootDiskRecord {
    RootDiskRecord {
        clone_source: None,
        id,
        machine_id: mid,
        store_id: pool.to_owned(),
        generation_id: None,
        template_id: tpl.to_owned(),
        capacity_bytes: 16384 * 64,
        stage: "ready".to_owned(),
        guid: Some(guid.to_owned()),
        origin_guid: "tsg".to_owned(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    }
}

fn mk_layout(id: String, mid: String, req: &str) -> StorageLayoutRecord {
    StorageLayoutRecord {
        id,
        machine_id: mid.clone(),
        previous_layout_id: None,
        actor_uid: 1000,
        request_id: req.to_owned(),
        storage: PersistentStorageRecord {
            layout: 1,
            machine_id: mid,
            volumes: vec![],
        },
        published_at: ts(),
    }
}

fn publish_single_root(store: &RegistryStore, layout: &StorageLayoutRecord, root: &RootDiskRecord) {
    store
        .publish_storage_layout(
            layout,
            &[LayoutMemberRow {
                position: 0,
                root_id: Some(root.id.clone()),
                data_id: None,
                store_id: root.store_id.clone(),
                guid: root.guid.clone().unwrap(),
                capacity_bytes: root.capacity_bytes,
                volume_key: String::new(),
            }],
        )
        .unwrap();
}

fn define_m(
    store: &RegistryStore,
    name: &str,
    purpose: &str,
    img: &str,
    kern: &str,
    vmm: &str,
    gen_id: Option<String>,
) -> sw_machined_core::wire::Machine {
    store
        .define_machine(
            &DefineMachineRequest {
                request_id: format!("req-{name}"),
                spec: MachineSpec {
                    purpose: purpose.to_owned(),
                    generation_id: gen_id,
                    name: name.to_owned(),
                    cpus: 2,
                    memory_mib: 512,
                    disk_gib: 4,
                    image_sha256: img.to_owned(),
                    kernel_sha256: kern.to_owned(),
                    vmm_sha256: vmm.to_owned(),
                    ..MachineSpec::default()
                },
            },
            1000,
            &MachineInputs {
                architecture: "x86_64".to_owned(),
                ..MachineInputs::default()
            },
        )
        .unwrap()
        .machine
}

#[test]
fn base_pipeline_and_public_builds_roundtrip_with_triggers() {
    let tmp = tempfile::tempdir().unwrap();
    let store = RegistryStore::open(&tmp.path().join("state"), Arc::new(SystemClock)).unwrap();
    let (img, kern, vmm) = (sha('a'), sha('b'), sha('c'));
    for (kind, digest) in [("image", &img), ("kernel", &kern), ("vmm", &vmm)] {
        let desc = ArtifactDescription {
            kind: kind.to_owned(),
            manifest_sha256: digest.clone(),
            architecture: "x86_64".to_owned(),
            guest_user: None,
            kernel_release: None,
            runtime_version: None,
            files: vec![],
        };
        store.upsert_artifact(&desc, 1000).unwrap();
    }
    let builder_m = define_m(&store, "bld-1", "", &img, &kern, &vmm, None);
    let pool_id = hex_id('1');
    store
        .upsert_storage_pool(&StoragePoolRecord {
            pool_name: Some("swpool".to_owned()),
            id: pool_id.clone(),
            request: StorageRequest {
                capacity_gib: 10,
                state_quota_gib: 1,
            },
            stage: "ready".to_owned(),
            backing: BackingIdentity::default(),
            guid: Some("pg".to_owned()),
            datasets: BTreeMap::new(),
            actor_uid: 1000,
            created_at: ts(),
            updated_at: ts(),
            error_code: None,
        })
        .unwrap();
    let tpl_id = hex_id('2');
    store
        .upsert_image_template(&ImageTemplateRecord {
            id: tpl_id.clone(),
            store_id: pool_id.clone(),
            image_sha256: img.clone(),
            source: ArtifactFileRecord {
                path: "root.img".to_owned(),
                sha256: img.clone(),
                bytes: 4096,
            },
            capacity_bytes: 16384 * 64,
            stage: "ready".to_owned(),
            guid: Some("tg".to_owned()),
            snapshot_guid: Some("tsg".to_owned()),
            actor_uid: 1000,
            created_at: ts(),
            updated_at: ts(),
            error_code: None,
        })
        .unwrap();

    let b_root = mk_root(
        hex_id('3'),
        builder_m.id.clone(),
        &pool_id,
        &tpl_id,
        "bg-root",
    );
    store.upsert_root_disk(&b_root).unwrap();
    let b_layout = mk_layout(hex_id('4'), builder_m.id.clone(), "b-lay");
    publish_single_root(&store, &b_layout, &b_root);
    let b_id = hex_id('5');
    store
        .upsert_builder_storage(
            &BuilderStorageRecord {
                id: b_id.clone(),
                machine: builder_m.clone(),
                store_id: pool_id.clone(),
                actor_uid: 1000,
                request_id: "bs-1".to_owned(),
                request: None,
                volume_ids: vec![b_root.id.clone()],
                filesystems: vec![],
                root: Some(b_root.clone()),
                data: vec![],
                layout: Some(b_layout.clone()),
                boots: vec![],
                recipe_sha256: sha('d'),
                stage: "ready".to_owned(),
                created_at: ts(),
                updated_at: ts(),
                error_code: None,
            },
            &b_layout.id,
            &sha('e'),
            &[StorageLayoutMemberRecord {
                position: 0,
                volume_id: b_root.id.clone(),
                volume_key: String::new(),
                capacity_bytes: b_root.capacity_bytes,
                filesystem_uuid: String::new(),
            }],
        )
        .unwrap();
    assert_eq!(store.list_builder_storage_members(&b_id).unwrap().len(), 1);

    // Public build + file + run + pin + public data + run
    let att_id = hex_id('6');
    store
        .create_launch_attempt(
            &mk_launch(att_id.clone(), builder_m.id.clone(), "b-run"),
            &LaunchBindings::default(),
        )
        .unwrap();
    let pb_id = hex_id('7');
    store
        .upsert_public_base_build(
            &PublicBaseBuildRecord {
                id: pb_id.clone(),
                builder_id: b_id.clone(),
                layout_id: b_layout.id.clone(),
                layout_sha256: sha('1'),
                actor_uid: 1000,
                request_id: "pb-1".to_owned(),
                inputs: json!({}),
                review: json!({}),
                stage: "ready".to_owned(),
                result: None,
                created_at: ts(),
                updated_at: ts(),
            },
            &builder_m.id,
            &sha('2'),
        )
        .unwrap();
    store
        .insert_public_base_build_file(&PublicBaseBuildFileRow {
            build_id: pb_id.clone(),
            position: 0,
            name: "rootfs.tar".to_owned(),
            sha256: sha('3'),
            bytes: 1024,
            attempt_id: Some(att_id.clone()),
            guest_boot_id: Some("gb-1".to_owned()),
            checked_at: Some("2026-12-29T12:00:00Z".to_owned()),
        })
        .unwrap();
    store
        .insert_public_base_build_run(&pb_id, &att_id, "gb-1", "2026-12-29T12:00:00Z")
        .unwrap();
    store
        .insert_public_base_build_pin(&pb_id, &att_id, "gb-1", "2026-12-29T12:00:00Z")
        .unwrap();
    let pd_id = hex_id('8');
    store
        .upsert_public_base_data(
            &PublicBaseDataRecord {
                id: pd_id.clone(),
                build_id: pb_id,
                actor_uid: 1000,
                request_id: "pd-1".to_owned(),
                inputs: json!({}),
                review: json!({}),
                stage: "ready".to_owned(),
                result: None,
                created_at: ts(),
                updated_at: ts(),
            },
            &sha('4'),
        )
        .unwrap();
    store
        .insert_public_base_data_run(&pd_id, &att_id, "gb-1", "2026-12-29T12:00:00Z")
        .unwrap();
    assert_eq!(store.list_public_base_builds().unwrap().len(), 1);
    assert!(store.get_public_base_data(&pd_id).unwrap().is_some());

    // Seal -> disk_generation -> capture -> base_generation
    let seal_id = hex_id('9');
    store
        .upsert_builder_seal_reservation(&BuilderSealReservationRecord {
            storage: None,
            id: seal_id.clone(),
            request_id: "seal-1".to_owned(),
            actor_uid: 1000,
            machine: builder_m.clone(),
            root: b_root,
            attempt_id: att_id.clone(),
            host_boot_id: "boot-1".to_owned(),
            guest_boot_id: "gb-1".to_owned(),
            invocation_id: "inv-1".to_owned(),
            stage: "held".to_owned(),
            abandon_actor_uid: None,
            created_at: ts(),
            updated_at: ts(),
        })
        .unwrap();
    store
        .insert_builder_seal_storage(
            &seal_id,
            &b_id,
            &b_layout.id,
            &json!({"builder_id": b_id, "layout_id": b_layout.id}),
        )
        .unwrap();
    store
        .upsert_builder_seal_preparation(&BuilderSealPreparationRecord {
            storage: None,
            application: None,
            reservation_id: seal_id.clone(),
            binding: json!({}),
            actor_uid: 1000,
            stage: "prepared".to_owned(),
            receipt: None,
            created_at: ts(),
            updated_at: ts(),
            error_code: None,
        })
        .unwrap();
    let dgen_id = hex_id('a');
    let dgen_rec = DiskGenerationRecord {
        seal_id: Some(seal_id.clone()),
        suspension_id: None,
        id: dgen_id.clone(),
        machine: builder_m.clone(),
        layout: b_layout.clone(),
        actor_uid: 1000,
        request_id: "dg-seal".to_owned(),
        stage: "planned".to_owned(),
        snapshots: vec![VolumeCheckpoint {
            id: hex_id('b'),
            guid: Some("sg-seal".to_owned()),
        }],
        error_code: None,
        created_at: ts(),
        updated_at: ts(),
    };
    store
        .upsert_disk_generation(
            &dgen_rec,
            &[DiskGenerationMemberRow {
                id: hex_id('b'),
                generation_id: dgen_id.clone(),
                machine_id: builder_m.id.clone(),
                layout_id: b_layout.id.clone(),
                position: 0,
                snapshot_guid: Some("sg-seal".to_owned()),
            }],
        )
        .unwrap();
    let mut cap_rec = BuilderSealCaptureRecord {
        complete: None,
        reservation_id: seal_id.clone(),
        checkpoint_id: None,
        binding: json!({}),
        exit: ExitStatusRecord {
            attempt_id: att_id,
            machine_id: builder_m.id.clone(),
            available: true,
            host_boot_id: None,
            invocation_id: None,
            result: None,
            code: None,
            status: None,
        },
        filesystem: None,
        actor_uid: 1000,
        stage: "planned".to_owned(),
        created_at: ts(),
        updated_at: ts(),
    };
    store
        .upsert_builder_seal_capture(&cap_rec, Some(&dgen_id))
        .unwrap();
    store
        .upsert_disk_generation(
            &DiskGenerationRecord {
                stage: "ready".to_owned(),
                ..dgen_rec
            },
            &[],
        )
        .unwrap();
    cap_rec.stage = "captured".to_owned();
    store
        .upsert_builder_seal_capture(&cap_rec, Some(&dgen_id))
        .unwrap();
    assert_eq!(
        store
            .get_builder_seal_capture(&seal_id)
            .unwrap()
            .unwrap()
            .stage,
        "captured"
    );

    let cand = BaseGenerationRecord {
        disk_generation_id: Some(dgen_id),
        storage_sha256: Some(sha('5')),
        snapshot_set_sha256: Some(sha('6')),
        id: hex_id('c'),
        capture_id: seal_id,
        checkpoint_id: None,
        snapshot_guid: None,
        actor_uid: 1000,
        request_id: "cand-1".to_owned(),
        created_at: ts(),
    };
    store.insert_base_generation(&cand).unwrap();

    // Local-gate verification -> boot -> inspection -> probe -> release -> campaign -> publication
    let v_m = define_m(
        &store,
        "ver-1",
        "base-verification",
        &img,
        &kern,
        &vmm,
        Some(cand.id.clone()),
    );
    let v_root = mk_root(hex_id('d'), v_m.id.clone(), &pool_id, &tpl_id, "vg-root");
    store.upsert_root_disk(&v_root).unwrap();
    let v_layout = mk_layout(hex_id('e'), v_m.id.clone(), "v-lay");
    publish_single_root(&store, &v_layout, &v_root);
    let plan = BaseVerificationRecord {
        gate: Some("local-gate-v1".to_owned()),
        storage_layout_id: Some(b_layout.id.clone()),
        id: hex_id('f'),
        source: cand.clone(),
        source_machine: builder_m,
        sealing_sha256: sha('7'),
        data_result_sha256: sha('8'),
        clones: vec![BaseVerificationClone {
            storage: None,
            machine: v_m.clone(),
            root: v_root.clone(),
        }],
        actor_uid: 1000,
        request_id: "vp-1".to_owned(),
        stage: "planned".to_owned(),
        created_at: ts(),
        updated_at: ts(),
    };
    store.upsert_base_verification(&plan).unwrap();
    let v_att = format!("1{:031x}", 1);
    store
        .create_launch_attempt(
            &mk_launch(v_att.clone(), v_m.id.clone(), "va-1"),
            &LaunchBindings::default(),
        )
        .unwrap();
    let boot_id = format!("2{:031x}", 1);
    store
        .upsert_base_verification_boot(
            &BaseVerificationBootRecord {
                storage: None,
                release_id: None,
                id: boot_id.clone(),
                plan_id: plan.id.clone(),
                clone: BaseVerificationClone {
                    storage: None,
                    machine: v_m.clone(),
                    root: v_root.clone(),
                },
                attempt_id: v_att.clone(),
                host_boot_id: "boot-1".to_owned(),
                guest_boot_id: "gb-v".to_owned(),
                invocation_id: "inv-v".to_owned(),
                identity: GuestInstanceIdentity {
                    binding: GuestInstanceBinding {
                        machine_id: v_m.id.clone(),
                        root_id: v_root.id,
                        root_guid: "vg-root".to_owned(),
                        name: "ver-1".to_owned(),
                    },
                    guest_machine_id: "gm-1".to_owned(),
                    public_keys: BTreeMap::new(),
                },
                actor_uid: 1000,
                request_id: "vb-1".to_owned(),
                stage: "held".to_owned(),
                created_at: ts(),
                updated_at: ts(),
            },
            Some(&sha('9')),
        )
        .unwrap();
    let insp_id = format!("3{:031x}", 1);
    store
        .upsert_base_inspection(&BaseInspectionRecord {
            id: insp_id.clone(),
            boot_id: boot_id.clone(),
            actor_uid: 1000,
            envelope: json!({}),
            stage: "checked".to_owned(),
            receipt: Some(json!({})),
            error_code: None,
            created_at: ts(),
            updated_at: ts(),
        })
        .unwrap();
    store
        .put_base_probe_challenge(
            &plan.id,
            &BaseProbeChallengeRecord {
                challenge: json!({}),
                actor_uid: 1000,
                created_at: ts(),
            },
        )
        .unwrap();
    let probe_id = format!("4{:031x}", 1);
    store
        .upsert_base_probe(
            &BaseProbeRecord {
                id: probe_id.clone(),
                boot_id: boot_id.clone(),
                inspection_id: Some(insp_id),
                predecessor_id: None,
                actor_uid: 1000,
                envelope: json!({}),
                spec: json!({"volume_policy": "complete-volumes-v1"}),
                stage: "checked".to_owned(),
                receipt: Some(json!({"schema": 2})),
                error_code: None,
                created_at: ts(),
                updated_at: ts(),
            },
            &plan.id,
            &v_m.id,
            "write",
        )
        .unwrap();
    let rel_id = format!("5{:031x}", 1);
    store
        .insert_base_verification_release(&BaseVerificationReleaseRecord {
            id: rel_id.clone(),
            boot_id,
            probe_id: probe_id.clone(),
            actor_uid: 1000,
            attempt_id: v_att,
            root_guid: "vg-root".to_owned(),
            checked_at: ts(),
        })
        .unwrap();
    let camp_id = format!("6{:031x}", 1);
    store
        .insert_base_campaign(
            &BaseCampaignRecord {
                gate: Some("local-gate-v1".to_owned()),
                id: camp_id.clone(),
                plan_id: plan.id,
                candidate_id: cand.id.clone(),
                storage_layout_id: b_layout.id,
                plan_sha256: sha('b'),
                snapshot_set_sha256: sha('c'),
                members: vec![],
                actor_uid: 1000,
                request_id: "camp-1".to_owned(),
                checked_at: ts(),
            },
            Some(&BaseCampaignMember {
                machine_id: v_m.id,
                layout_id: v_layout.id,
                write_probe_id: probe_id,
                persist_probe_id: None,
                write_release_id: rel_id,
                persist_release_id: None,
                evidence_sha256: sha('a'),
            }),
        )
        .unwrap();
    let pub_id = format!("7{:031x}", 1);
    store
        .publish_application_base(
            &BasePublication {
                gate: Some("local-gate-v1".to_owned()),
                id: pub_id.clone(),
                request: None,
                policy: "local-gate-v1".to_owned(),
                actor_uid: 1000,
                published_at: Some(ts()),
            },
            &cand.id,
            &camp_id,
            None,
            "pub-1",
        )
        .unwrap();
    assert_eq!(
        store
            .current_application_base()
            .unwrap()
            .publication
            .unwrap()
            .id,
        pub_id
    );
    assert_eq!(store.list_base_publications().unwrap().len(), 1);
}
