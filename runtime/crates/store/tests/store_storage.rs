//! Round-trip tests for storage, checkpoints, suspensions, resumes, and base/public-base tables.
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
    ArtifactDescription, ArtifactFileRecord, BackingIdentity, DataVolumeRecord,
    DefineMachineRequest, ImageTemplateRecord, LaunchAttempt, LaunchProcess, MachineSpec,
    PersistentStorageRecord, ResumeRecord, RootCheckpointRecord, RootDiskRecord, RootRestoreRecord,
    StorageLayoutRecord, StoragePoolRecord, StorageRequest, SuspensionRecord,
};
use sw_machined_store::{LaunchBindings, LayoutMemberRow, MachineInputs, RegistryStore};

fn ts() -> Timestamp {
    "2026-12-29T12:00:00Z".parse().unwrap()
}

fn sha(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn hex_id(ch: char) -> String {
    std::iter::repeat_n(ch, 32).collect()
}

fn open_temp() -> (tempfile::TempDir, RegistryStore) {
    let tmp = tempfile::tempdir().unwrap();
    let store = RegistryStore::open(&tmp.path().join("state"), Arc::new(SystemClock)).unwrap();
    (tmp, store)
}

fn seed_artifacts(store: &RegistryStore) -> (String, String, String) {
    let img = sha('a');
    let kern = sha('b');
    let vmm = sha('c');
    for (kind, digest) in [("image", &img), ("kernel", &kern), ("vmm", &vmm)] {
        store
            .upsert_artifact(
                &ArtifactDescription {
                    kind: kind.to_owned(),
                    manifest_sha256: digest.clone(),
                    architecture: "x86_64".to_owned(),
                    guest_user: None,
                    kernel_release: None,
                    runtime_version: None,
                    files: vec![],
                },
                1000,
            )
            .unwrap();
    }
    (img, kern, vmm)
}

fn make_machine(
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
fn storage_checkpoints_suspensions_and_resumes_roundtrip() {
    let (_tmp, store) = open_temp();
    let (img, kern, vmm) = seed_artifacts(&store);
    let m = make_machine(&store, "st-1", "", &img, &kern, &vmm, None);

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
            guid: Some("pg-1".to_owned()),
            datasets: BTreeMap::new(),
            actor_uid: 1000,
            created_at: ts(),
            updated_at: ts(),
            error_code: None,
        })
        .unwrap();
    assert!(store.get_storage_pool().unwrap().is_some());

    let tpl_id = hex_id('2');
    store
        .upsert_image_template(&ImageTemplateRecord {
            id: tpl_id.clone(),
            store_id: pool_id.clone(),
            image_sha256: img.clone(),
            source: ArtifactFileRecord {
                path: "root.img".to_owned(),
                sha256: img,
                bytes: 4096,
            },
            capacity_bytes: 16384 * 64,
            stage: "ready".to_owned(),
            guid: Some("tg-1".to_owned()),
            snapshot_guid: Some("tsg-1".to_owned()),
            actor_uid: 1000,
            created_at: ts(),
            updated_at: ts(),
            error_code: None,
        })
        .unwrap();
    assert!(
        store
            .get_image_template_by_digest(&pool_id, &sha('a'))
            .unwrap()
            .is_some()
    );

    let root = RootDiskRecord {
        clone_source: None,
        id: hex_id('3'),
        machine_id: m.id.clone(),
        store_id: pool_id.clone(),
        generation_id: None,
        template_id: tpl_id,
        capacity_bytes: 16384 * 64,
        stage: "ready".to_owned(),
        guid: Some("rg-1".to_owned()),
        origin_guid: "tsg-1".to_owned(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    store.upsert_root_disk(&root).unwrap();
    assert_eq!(
        store.get_root_disk_for_machine(&m.id).unwrap().unwrap().id,
        root.id
    );

    let data = DataVolumeRecord {
        clone_source: None,
        id: hex_id('4'),
        machine_id: m.id.clone(),
        store_id: pool_id.clone(),
        key: "var".to_owned(),
        capacity_bytes: 16384 * 32,
        guid: Some("dg-1".to_owned()),
        stage: "ready".to_owned(),
        actor_uid: 1000,
        request_id: "dv-1".to_owned(),
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    store.upsert_data_volume(&data).unwrap();
    assert_eq!(store.list_data_volumes(Some(&m.id)).unwrap().len(), 1);

    let layout = StorageLayoutRecord {
        id: hex_id('5'),
        machine_id: m.id.clone(),
        previous_layout_id: None,
        actor_uid: 1000,
        request_id: "lay-1".to_owned(),
        storage: PersistentStorageRecord {
            layout: 1,
            machine_id: m.id.clone(),
            volumes: vec![],
        },
        published_at: ts(),
    };
    store
        .publish_storage_layout(
            &layout,
            &[
                LayoutMemberRow {
                    position: 0,
                    root_id: Some(root.id.clone()),
                    data_id: None,
                    store_id: pool_id.clone(),
                    guid: "rg-1".to_owned(),
                    capacity_bytes: root.capacity_bytes,
                    volume_key: String::new(),
                },
                LayoutMemberRow {
                    position: 1,
                    root_id: None,
                    data_id: Some(data.id.clone()),
                    store_id: pool_id,
                    guid: "dg-1".to_owned(),
                    capacity_bytes: data.capacity_bytes,
                    volume_key: "var".to_owned(),
                },
            ],
        )
        .unwrap();
    assert_eq!(
        store.get_machine_storage_head(&m.id).unwrap().unwrap().id,
        layout.id
    );
    assert_eq!(store.list_layout_members(&layout.id).unwrap().len(), 2);

    let cp1 = RootCheckpointRecord {
        id: hex_id('6'),
        request_id: "cp-1".to_owned(),
        actor_uid: 1000,
        machine: m.clone(),
        root: root.clone(),
        stage: "ready".to_owned(),
        snapshot_guid: Some("cp-g1".to_owned()),
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    let cp2 = RootCheckpointRecord {
        id: hex_id('7'),
        request_id: "cp-2".to_owned(),
        ..cp1.clone()
    };
    store.upsert_root_checkpoint(&cp1).unwrap();
    store.upsert_root_checkpoint(&cp2).unwrap();
    store
        .upsert_root_restore(&RootRestoreRecord {
            id: hex_id('8'),
            request_id: "rr-1".to_owned(),
            actor_uid: 1000,
            machine: m.clone(),
            root: root.clone(),
            source: cp1.clone(),
            preservation_checkpoint_id: cp2.id.clone(),
            stage: "ready".to_owned(),
            scratch_guid: None,
            source_filesystem: Default::default(),
            copy: json!({}),
            created_at: ts(),
            updated_at: ts(),
            error_code: None,
        })
        .unwrap();
    assert_eq!(store.list_root_restores().unwrap().len(), 1);

    // Suspension -> memory capture -> saved_generation -> resume -> resume_authority
    let attempt = LaunchAttempt {
        resume_generation_id: None,
        id: hex_id('9'),
        machine_id: m.id.clone(),
        request_id: "l-1".to_owned(),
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
    };
    store
        .create_launch_attempt(
            &attempt,
            &LaunchBindings {
                root_id: Some(root.id.clone()),
                network_lease_id: None,
                storage_layout_id: Some(layout.id.clone()),
                storage_layout_sha256: Some(sha('f')),
            },
        )
        .unwrap();
    let susp = SuspensionRecord {
        id: hex_id('a'),
        machine: m.clone(),
        source: attempt.clone(),
        actor_uid: 1000,
        request_id: "s-1".to_owned(),
        stage: "ready".to_owned(),
        capture_id: hex_id('b'),
        checkpoint_request_id: "cp-1".to_owned(),
        generation: None,
        error_code: None,
        error_detail: None,
        created_at: ts(),
        updated_at: ts(),
    };
    store.upsert_suspension(&susp, Some("held")).unwrap();
    store
        .upsert_memory_capture(
            &susp.capture_id,
            &susp.id,
            &m.id,
            "ready",
            &json!({"bytes": 128}),
        )
        .unwrap();
    store
        .insert_saved_generation(
            &susp.id,
            &m.id,
            Some(&cp1.id),
            None,
            &susp.capture_id,
            &json!({"ok": true}),
        )
        .unwrap();
    assert!(store.get_saved_generation(&susp.id).unwrap().is_some());

    let resume_attempt = LaunchAttempt {
        id: hex_id('c'),
        request_id: "l-2".to_owned(),
        ..attempt
    };
    store
        .create_launch_attempt(&resume_attempt, &LaunchBindings::default())
        .unwrap();
    let res = ResumeRecord {
        clock_required: false,
        clock: None,
        id: hex_id('d'),
        machine_id: m.id.clone(),
        generation_id: susp.id.clone(),
        attempt_id: resume_attempt.id.clone(),
        actor_uid: 1000,
        request_id: "res-1".to_owned(),
        stage: "ready".to_owned(),
        files: None,
        result: None,
        error_code: None,
        error_detail: None,
        created_at: ts(),
        updated_at: ts(),
    };
    store.upsert_resume(&res).unwrap();
    store
        .put_resume_authority(&susp.id, &res.id, &resume_attempt.id, &json!({"pid": 42}))
        .unwrap();
    assert_eq!(
        store.get_resume_authority(&susp.id).unwrap().unwrap()["pid"],
        42
    );
}
