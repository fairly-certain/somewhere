//! Core store tests: schema-72 init, reopen, refusals, flock, WAL concurrency, retirement guards.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "integration tests use threads, temp files, and direct sqlite verification"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Barrier};
use std::thread;

use jiff::Timestamp;
use rusqlite::Connection;
use serde_json::json;
use sw_compute::SystemClock;
use sw_machined_core::wire::{
    ArtifactDescription, ArtifactFileRecord, BackingIdentity, DefineMachineRequest,
    DiskGenerationRecord, GenerationRetirementRecord, ImageTemplateRecord, LaunchAttempt,
    LaunchProcess, MachineSpec, PersistentStorageRecord, RootDiskRecord, StorageLayoutRecord,
    StoragePoolRecord, StorageRequest, VolumeCheckpoint,
};
use sw_machined_store::{
    DiskGenerationMemberRow, LAUNCH_HISTORY_PAGE_ITEMS, LaunchBindings, MachineInputs,
    REGISTRY_SCHEMA_VERSION, RegistryStore, StoreError, decode_launch_history_cursor,
    derive_machine_mac, encode_launch_history_cursor, generation_consumers, is_hex_id,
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

fn hex_id_num(n: u128) -> String {
    format!("{n:032x}")
}

fn open_temp() -> (tempfile::TempDir, RegistryStore) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = RegistryStore::open(&dir, Arc::new(SystemClock)).unwrap();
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
                    guest_user: (kind == "image").then(|| "agent".to_owned()),
                    kernel_release: (kind == "kernel").then(|| "6.12.0".to_owned()),
                    runtime_version: (kind == "vmm").then(|| "1.0.0".to_owned()),
                    files: vec![],
                },
                1000,
            )
            .unwrap();
    }
    (img, kern, vmm)
}

fn define_test_machine(
    store: &RegistryStore,
    name: &str,
    req_id: &str,
    img: &str,
    kern: &str,
    vmm: &str,
) -> sw_machined_core::wire::Machine {
    store
        .define_machine(
            &DefineMachineRequest {
                request_id: req_id.to_owned(),
                spec: MachineSpec {
                    name: name.to_owned(),
                    cpus: 2,
                    memory_mib: 1024,
                    disk_gib: 8,
                    image_sha256: img.to_owned(),
                    kernel_sha256: kern.to_owned(),
                    vmm_sha256: vmm.to_owned(),
                    ..MachineSpec::default()
                },
            },
            1000,
            &MachineInputs {
                architecture: "x86_64".to_owned(),
                guest_user: Some("agent".to_owned()),
                guest_protocol: 2,
                runtime_version: "1.0.0".to_owned(),
                kernel_release: "6.12.0".to_owned(),
            },
        )
        .unwrap()
        .machine
}

#[test]
fn schema_72_init_reopen_and_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let first_id = {
        let store = RegistryStore::open(&dir, Arc::new(SystemClock)).unwrap();
        let id = store.registry_identity().to_owned();
        assert!(is_hex_id(&id), "registry_id must be 32 lowercase hex: {id}");
        store
            .with_reader(|conn| {
                let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
                assert_eq!(version, REGISTRY_SCHEMA_VERSION);
                let tables: i64 = conn.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='table'",
                    [],
                    |r| r.get(0),
                )?;
                assert!(tables >= 50, "expected full schema-72 tables, got {tables}");
                let consumers = generation_consumers(conn)?;
                assert!(
                    consumers.len() >= 6,
                    "expected >=6 generation consumers, got {}",
                    consumers.len()
                );
                Ok(())
            })
            .unwrap();
        id
    };

    let reopened = RegistryStore::open(&dir, Arc::new(SystemClock)).unwrap();
    assert_eq!(reopened.registry_identity(), first_id);
}

#[test]
fn refuses_schema_71_and_73_without_mutating() {
    for (version, want) in [
        (71_i64, "older than schema 72"),
        (73_i64, "unsupported runtime registry schema 73"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        {
            let store = RegistryStore::open(&dir, Arc::new(SystemClock)).unwrap();
            store
                .with_writer(|conn| {
                    conn.execute_batch(&format!("PRAGMA user_version={version};"))?;
                    Ok(())
                })
                .unwrap();
        }
        let db_path = dir.join("runtime.db");
        let before = std::fs::read(&db_path).unwrap();
        let err = RegistryStore::open(&dir, Arc::new(SystemClock)).unwrap_err();
        assert!(
            matches!(err, StoreError::Schema(_)) && err.to_string().contains(want),
            "version {version}: expected {want:?}, got {err:?}"
        );
        let after = std::fs::read(&db_path).unwrap();
        assert_eq!(before, after, "refused open mutated runtime.db");
    }
}

#[test]
fn double_open_refused_by_flock_and_releases_on_drop() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let first = RegistryStore::open(&dir, Arc::new(SystemClock)).unwrap();
    let err = RegistryStore::open(&dir, Arc::new(SystemClock)).unwrap_err();
    assert!(
        matches!(err, StoreError::Locked(_)),
        "expected Locked, got {err:?}"
    );
    let id = first.registry_identity().to_owned();
    drop(first);
    let second = RegistryStore::open(&dir, Arc::new(SystemClock)).unwrap();
    assert_eq!(second.registry_identity(), id);
}

#[test]
fn open_read_only_snapshot_reads_without_locking_or_writing() {
    let (_tmp, store) = open_temp();
    let _ = seed_artifacts(&store);
    let snap =
        RegistryStore::open_read_only_snapshot(store.db_path(), Arc::new(SystemClock)).unwrap();
    assert!(snap.is_read_only());
    assert_eq!(snap.registry_identity(), store.registry_identity());
    assert_eq!(snap.list_artifacts().unwrap().len(), 3);
    let err = snap.with_write_tx(|_| Ok(())).unwrap_err();
    assert!(matches!(err, StoreError::Invalid { .. }));
}

#[test]
fn wal_reader_does_not_block_behind_active_write_tx() {
    let (_tmp, store) = open_temp();
    let (img, kern, vmm) = seed_artifacts(&store);
    let _ = define_test_machine(&store, "alpha", "req-1", &img, &kern, &vmm);
    let store = Arc::new(store);
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));

    let s_w = Arc::clone(&store);
    let e_w = Arc::clone(&entered);
    let r_w = Arc::clone(&release);
    let writer = thread::spawn(move || {
        s_w.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_broker_channels(machine_id, actor_uid, directory, updated_at) \
                 VALUES(?1, 1000, '/tmp/ch', '2026-12-29T12:00:00Z')",
                [s_w.list_machines().unwrap()[0].id.clone()],
            )?;
            e_w.wait();
            r_w.wait();
            Ok(())
        })
        .unwrap();
    });

    entered.wait();
    // Reader pool must read committed state immediately without waiting for writer commit.
    let machines = store.list_machines().unwrap();
    assert_eq!(machines.len(), 1);
    assert!(store.list_broker_channels().unwrap().is_empty());
    release.wait();
    writer.join().unwrap();
    assert_eq!(store.list_broker_channels().unwrap().len(), 1);
}

#[test]
fn generation_retirement_trigger_and_reference_check() {
    let (_tmp, store) = open_temp();
    let (img, kern, vmm) = seed_artifacts(&store);
    let m = define_test_machine(&store, "gen-src", "req-gen", &img, &kern, &vmm);
    let pool_id = hex_id('1');
    store
        .upsert_storage_pool(&StoragePoolRecord {
            pool_name: Some("swpool".to_owned()),
            id: pool_id.clone(),
            request: StorageRequest {
                capacity_gib: 20,
                state_quota_gib: 2,
            },
            stage: "ready".to_owned(),
            backing: BackingIdentity::default(),
            guid: Some("g-pool".to_owned()),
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
            guid: Some("g-tpl".to_owned()),
            snapshot_guid: Some("g-tpl-snap".to_owned()),
            actor_uid: 1000,
            created_at: ts(),
            updated_at: ts(),
            error_code: None,
        })
        .unwrap();
    let root_id = hex_id('3');
    store
        .upsert_root_disk(&RootDiskRecord {
            clone_source: None,
            id: root_id.clone(),
            machine_id: m.id.clone(),
            store_id: pool_id.clone(),
            generation_id: None,
            template_id: tpl_id,
            capacity_bytes: 16384 * 64,
            stage: "ready".to_owned(),
            guid: Some("g-root".to_owned()),
            origin_guid: "g-tpl-snap".to_owned(),
            actor_uid: 1000,
            created_at: ts(),
            updated_at: ts(),
            error_code: None,
        })
        .unwrap();
    let layout_id = hex_id('4');
    let layout = StorageLayoutRecord {
        id: layout_id.clone(),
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
            &[sw_machined_store::LayoutMemberRow {
                position: 0,
                root_id: Some(root_id.clone()),
                data_id: None,
                store_id: pool_id,
                guid: "g-root".to_owned(),
                capacity_bytes: 16384 * 64,
                volume_key: String::new(),
            }],
        )
        .unwrap();
    let gen_id = hex_id('5');
    let snap_id = hex_id('6');
    store
        .upsert_disk_generation(
            &DiskGenerationRecord {
                seal_id: None,
                suspension_id: None,
                id: gen_id.clone(),
                machine: m.clone(),
                layout,
                actor_uid: 1000,
                request_id: "gen-1".to_owned(),
                stage: "ready".to_owned(),
                snapshots: vec![VolumeCheckpoint {
                    id: snap_id.clone(),
                    guid: Some("sg-1".to_owned()),
                }],
                error_code: None,
                created_at: ts(),
                updated_at: ts(),
            },
            &[DiskGenerationMemberRow {
                id: snap_id,
                generation_id: gen_id.clone(),
                machine_id: m.id.clone(),
                layout_id,
                position: 0,
                snapshot_guid: Some("sg-1".to_owned()),
            }],
        )
        .unwrap();

    // No references yet -> retirement check passes, liveness is live.
    store
        .check_generation_retirement_references(&gen_id)
        .unwrap();
    let live = store.disk_generation_liveness(&gen_id).unwrap().unwrap();
    assert!(live.live);

    // Start retirement; trigger must refuse new portable_export referencing gen_id.
    let ret_id = hex_id('7');
    store
        .upsert_generation_retirement(
            &GenerationRetirementRecord {
                cancel_request_id: None,
                id: ret_id,
                actor_uid: 1000,
                request: json!({"generation_id": gen_id}),
                plan: json!({"objects": []}),
                stage: "reviewing".to_owned(),
                error_code: None,
                created_at: ts(),
                updated_at: ts(),
            },
            &gen_id,
            &m.id,
            "ret-1",
        )
        .unwrap();

    let clone_m = define_test_machine(&store, "clone-1", "req-cl", &img, &kern, &vmm);
    let err = store
        .with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO generation_clones(id, generation_id, machine_id, actor_uid, request_id, stage, record) \
                 VALUES(?1, ?2, ?3, 1000, 'c-1', 'preparing', '{}')",
                [hex_id('8'), gen_id.clone(), clone_m.id.clone()],
            )?;
            Ok(())
        })
        .unwrap_err();
    assert!(
        err.to_string().contains("disk generation is retiring"),
        "got {err}"
    );

    // Confirm reference check passes when clone was never created.
    store
        .check_generation_retirement_references(&gen_id)
        .unwrap();
    // Confirm deterministic MAC helper.
    assert_eq!(derive_machine_mac(3), "02:fc:00:00:00:03");
    assert_eq!(derive_machine_mac(0x0102_0304), "02:fc:01:02:03:04");
}

#[test]
fn launch_history_pagination_cursor_and_rowid_fence() {
    let (_tmp, store) = open_temp();
    let (img, kern, vmm) = seed_artifacts(&store);
    let m1 = define_test_machine(&store, "m1", "r1", &img, &kern, &vmm);
    let m2 = define_test_machine(&store, "m2", "r2", &img, &kern, &vmm);

    for i in 1..=70_u128 {
        let mid = if i % 2 == 0 { &m2.id } else { &m1.id };
        // Start IDs at 0x100 so we can insert a late row sorting BEFORE existing rows.
        let id = hex_id_num(i + 0x100);
        let attempt = LaunchAttempt {
            resume_generation_id: None,
            id,
            machine_id: mid.clone(),
            request_id: format!("launch-{i}"),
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
            .create_launch_attempt(&attempt, &LaunchBindings::default())
            .unwrap();
    }

    let first = store
        .launches_page("", None, LAUNCH_HISTORY_PAGE_ITEMS)
        .unwrap();
    assert_eq!(first.attempts.len(), 64);
    assert_eq!(first.through, 70);
    let cursor = first.next.clone().unwrap();

    // Insert a late launch with a lexically smaller ID; rowid fence must exclude it.
    let late = LaunchAttempt {
        resume_generation_id: None,
        id: hex_id_num(1),
        machine_id: m1.id.clone(),
        request_id: "launch-late".to_owned(),
        actor_uid: 1000,
        mode: "cold".to_owned(),
        stage: "preparing".to_owned(),
        desired: "running".to_owned(),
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
        .create_launch_attempt(&late, &LaunchBindings::default())
        .unwrap();

    let second = store
        .launches_page(&cursor, None, LAUNCH_HISTORY_PAGE_ITEMS)
        .unwrap();
    assert_eq!(second.attempts.len(), 6);
    assert_eq!(second.through, 70);
    assert!(second.next.is_none());
    assert!(second.attempts.iter().all(|a| a.id != hex_id_num(1)));

    // Unfinished list and latest launch see the late running attempt.
    assert_eq!(store.list_unfinished_launches().unwrap().len(), 1);
    assert_eq!(
        store.latest_launch_for_machine(&m1.id).unwrap().unwrap().id,
        hex_id_num(1)
    );

    // Machine-scoped pagination & cursor mismatch refusal.
    let mp = store.launches_page("", Some(&m2.id), 10).unwrap();
    assert_eq!(mp.attempts.len(), 10);
    assert!(mp.attempts.iter().all(|a| a.machine_id == m2.id));
    let mc = mp.next.unwrap();
    assert!(store.launches_page(&mc, Some(&m1.id), 10).is_err());
    assert!(store.launches_page(&mc, None, 10).is_err());
    let decoded = decode_launch_history_cursor(&mc).unwrap();
    assert_eq!(decoded.machine, m2.id);
    assert_eq!(encode_launch_history_cursor(&decoded).unwrap(), mc);
    assert!(decode_launch_history_cursor("not-valid!!!").is_err());

    // Confirm raw rusqlite read also matches.
    let raw =
        Connection::open_with_flags(store.db_path(), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let count: i64 = raw
        .query_row("SELECT count(*) FROM launch_attempts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 71);
}
