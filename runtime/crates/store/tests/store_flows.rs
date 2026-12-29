//! Round-trip CRUD tests across artifacts, machines, broker, network, captures, cleanup, and base.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "integration tests use temp files and unwrap directly"
)]

use std::sync::Arc;

use jiff::Timestamp;
use serde_json::json;
use sw_compute::SystemClock;
use sw_machined_core::wire::{
    ArtifactDescription, CaptureRestore, CleanupRecord, DefineMachineRequest,
    DestructionReservationRecord, HostIdentityRecord, MachineCapture, MachineRetirement,
    MachineSpec, NetworkFirewallRecord, NetworkLeaseRecord, NetworkRequest,
    NetworkResolverObservation, NetworkResolverPlan, NetworkResolverRecord,
    NetworkServiceObservation, NetworkServicesRecord, NetworkTopologyRecord,
};
use sw_machined_store::{MachineInputs, RegistryStore, StoreError};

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

fn seed_machine(store: &RegistryStore, name: &str) -> sw_machined_core::wire::Machine {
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
    store
        .define_machine(
            &DefineMachineRequest {
                request_id: format!("req-{name}"),
                spec: MachineSpec {
                    name: name.to_owned(),
                    cpus: 2,
                    memory_mib: 512,
                    disk_gib: 4,
                    image_sha256: img,
                    kernel_sha256: kern,
                    vmm_sha256: vmm,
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
fn artifact_import_lifecycle_and_recovery() {
    let (_tmp, store) = open_temp();
    let d1 = ArtifactDescription {
        kind: "image".to_owned(),
        manifest_sha256: sha('1'),
        architecture: "x86_64".to_owned(),
        guest_user: Some("agent".to_owned()),
        kernel_release: None,
        runtime_version: None,
        files: vec![],
    };
    let d2 = ArtifactDescription {
        kind: "kernel".to_owned(),
        manifest_sha256: sha('2'),
        architecture: "x86_64".to_owned(),
        guest_user: None,
        kernel_release: Some("6.12".to_owned()),
        runtime_version: None,
        files: vec![],
    };
    let d3 = ArtifactDescription {
        kind: "vmm".to_owned(),
        manifest_sha256: sha('3'),
        architecture: "x86_64".to_owned(),
        guest_user: None,
        kernel_release: None,
        runtime_version: Some("1.0".to_owned()),
        files: vec![],
    };

    // Complete flow: begin -> advance(verified) -> complete
    let imp1 = store.begin_artifact_import(None, &d1, 1000).unwrap();
    assert_eq!(imp1.stage, "receiving");
    let imp1 = store.advance_artifact_import(&imp1.id, "verified").unwrap();
    assert_eq!(imp1.stage, "verified");
    let art = store.complete_artifact_import(&imp1.id).unwrap();
    assert_eq!(art.description.manifest_sha256, d1.manifest_sha256);
    assert_eq!(
        store
            .get_artifact("image", &d1.manifest_sha256)
            .unwrap()
            .unwrap(),
        art
    );

    // Recovery: receiving -> failed(interrupted-upload); verified -> returned for check
    let imp2 = store.begin_artifact_import(None, &d2, 1000).unwrap();
    let imp3 = store.begin_artifact_import(None, &d3, 1000).unwrap();
    store.advance_artifact_import(&imp3.id, "verified").unwrap();

    let (failed_ids, verified) = store.recover_artifact_imports().unwrap();
    assert_eq!(failed_ids, vec![imp2.id.clone()]);
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].id, imp3.id);
    let after2 = store.get_artifact_import(&imp2.id).unwrap().unwrap();
    assert_eq!(after2.stage, "failed");
    assert_eq!(after2.error_code.as_deref(), Some("interrupted-upload"));
    assert_eq!(store.list_artifact_imports().unwrap().len(), 3);
}

#[test]
fn machine_idempotency_conflict_and_broker_channels() {
    let (_tmp, store) = open_temp();
    let m1 = seed_machine(&store, "web-1");
    assert_eq!(m1.vsock_cid, 3);
    assert_eq!(m1.mac, "02:fc:00:00:00:03");

    // Replaying same (owner_uid, request_id) with identical spec returns already_present.
    let dup = store
        .define_machine(
            &DefineMachineRequest {
                request_id: m1.request_id.clone(),
                spec: m1.spec.clone(),
            },
            1000,
            &MachineInputs::default(),
        )
        .unwrap();
    assert!(dup.already_present);
    assert_eq!(dup.machine.id, m1.id);

    // Replaying with different spec fails with Conflict.
    let mut bad_spec = m1.spec.clone();
    bad_spec.cpus = 8;
    let err = store
        .define_machine(
            &DefineMachineRequest {
                request_id: m1.request_id.clone(),
                spec: bad_spec,
            },
            1000,
            &MachineInputs::default(),
        )
        .unwrap_err();
    assert!(matches!(err, StoreError::Conflict { .. }));

    // Lookups by name and request.
    assert_eq!(
        store.get_machine_by_name("web-1").unwrap().unwrap().id,
        m1.id
    );
    assert_eq!(
        store
            .get_machine_by_request(1000, &m1.request_id)
            .unwrap()
            .unwrap()
            .id,
        m1.id
    );

    // Broker channel CRUD + validation.
    assert!(
        store
            .upsert_broker_channel(&m1.id, 1000, "relative/bad")
            .is_err()
    );
    let ch = store
        .upsert_broker_channel(&m1.id, 1000, "/run/sw-broker/web-1")
        .unwrap();
    assert_eq!(store.get_broker_channel(&m1.id).unwrap().unwrap(), ch);
    assert_eq!(store.list_broker_channels().unwrap().len(), 1);
    assert!(store.clear_broker_channel(&m1.id).unwrap());
    assert!(store.get_broker_channel(&m1.id).unwrap().is_none());
}

#[test]
fn network_topology_slot_allocator_and_inventory() {
    let (_tmp, store) = open_temp();
    let m = seed_machine(&store, "net-1");
    let net_id = hex_id('9');
    store
        .upsert_network_topology(&NetworkTopologyRecord {
            id: net_id.clone(),
            spec: NetworkRequest {
                subnet: "10.99.0.0/24".to_owned(),
                mtu: 1500,
            },
            gateway: "10.99.0.1".to_owned(),
            bridge: "swbr0".to_owned(),
            bridge_mac: "02:fd:99:99:99:99".to_owned(),
            bridge_index: 10,
            carrier_index: 11,
            host_boot_id: "boot-1".to_owned(),
            stage: "topology-ready".to_owned(),
            actor_uid: 1000,
            created_at: ts(),
            updated_at: ts(),
            error_code: None,
        })
        .unwrap();
    assert_eq!(store.allocate_network_slot().unwrap(), 2);
    assert_eq!(store.allocate_network_slot().unwrap(), 3);

    store
        .upsert_host_identity(
            &HostIdentityRecord {
                machine_id: m.id.clone(),
                name: "sw-net-1".to_owned(),
                uid: 60001,
                gid: 60001,
                stage: "ready".to_owned(),
                actor_uid: 1000,
                created_at: ts(),
                updated_at: ts(),
                error_code: None,
            },
            true,
        )
        .unwrap();

    let lease = NetworkLeaseRecord {
        id: hex_id('e'),
        network_id: net_id.clone(),
        machine_id: m.id.clone(),
        name: m.spec.name.clone(),
        address: "10.99.0.2".to_owned(),
        mac: m.mac.clone(),
        tap: "fg0000000001".to_owned(),
        tap_index: 12,
        uid: 60001,
        gid: 60001,
        host_boot_id: "boot-1".to_owned(),
        stage: "reserved".to_owned(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    store.create_network_lease(&lease).unwrap();
    store
        .upsert_network_services(&NetworkServicesRecord {
            network_id: net_id.clone(),
            host_boot_id: "boot-1".to_owned(),
            config_sha256: sha('d'),
            stage: "ready".to_owned(),
            actor_uid: 1000,
            created_at: ts(),
            updated_at: ts(),
            observation: NetworkServiceObservation {
                invocation_id: "inv-1".to_owned(),
                pid: 123,
                config_sha256: sha('d'),
            },
            error_code: None,
        })
        .unwrap();
    store
        .put_firewall_generation(&net_id, &sha('f'), &json!({"rules": []}))
        .unwrap();
    store
        .upsert_network_firewall(&NetworkFirewallRecord {
            network_id: net_id.clone(),
            host_boot_id: "boot-1".to_owned(),
            desired_sha256: sha('f'),
            observed_sha256: sha('f'),
            stage: "ready".to_owned(),
            actor_uid: 1000,
            created_at: ts(),
            updated_at: ts(),
            error_code: None,
        })
        .unwrap();
    store
        .upsert_network_resolver(&NetworkResolverRecord {
            plan: NetworkResolverPlan {
                network_id: net_id.clone(),
                host_boot_id: "boot-1".to_owned(),
                bridge: "swbr0".to_owned(),
                bridge_index: 10,
                gateway: "10.99.0.1".to_owned(),
                domain: "forge.test".to_owned(),
                dns_generation: "gen-1".to_owned(),
            },
            stage: "ready".to_owned(),
            actor_uid: 1000,
            created_at: ts(),
            updated_at: ts(),
            observation: NetworkResolverObservation {
                service_owner: "systemd-resolved".to_owned(),
                resolver_mode: "domain".to_owned(),
                dns_generation: "gen-1".to_owned(),
            },
            error_code: None,
        })
        .unwrap();

    let inv = store.network_inventory().unwrap();
    assert!(inv.topology.is_some());
    assert!(inv.service.is_some());
    assert!(inv.firewall.is_some());
    assert!(inv.resolver.is_some());
    assert_eq!(inv.active_leases.len(), 1);
    assert!(
        store
            .set_network_lease_state(&lease.id, "released")
            .unwrap()
    );
    let inv2 = store.network_inventory().unwrap();
    assert_eq!(inv2.leases.len(), 1);
    assert!(inv2.active_leases.is_empty());
}

#[test]
fn captures_and_full_cleanup_retirement_chain() {
    let (_tmp, store) = open_temp();
    let m = seed_machine(&store, "cap-1");

    let cap = MachineCapture {
        id: hex_id('1'),
        request_id: "cap-req-1".to_owned(),
        actor_uid: 1000,
        name: "snap-1".to_owned(),
        machine_id: m.id.clone(),
        layout_id: None,
        generation_id: None,
        snapshots: vec![],
        stage: "ready".to_owned(),
        retire_request_id: None,
        review_sha256: None,
        error_code: None,
        created_at: ts(),
        updated_at: ts(),
    };
    store.upsert_machine_capture(&cap).unwrap();
    assert_eq!(
        store.get_machine_capture(&cap.id).unwrap().unwrap().name,
        "snap-1"
    );
    assert_eq!(
        store
            .list_machine_captures(Some(1000), Some(&m.id))
            .unwrap()
            .len(),
        1
    );

    let restore = CaptureRestore {
        id: hex_id('2'),
        request_id: "rst-req-1".to_owned(),
        actor_uid: 1000,
        capture_id: cap.id.clone(),
        machine_id: m.id.clone(),
        generation_id: String::new(),
        stage: "ready".to_owned(),
        rolled_back: 1,
        error_code: None,
        created_at: ts(),
        updated_at: ts(),
    };
    store.upsert_capture_restore(&restore).unwrap();
    assert_eq!(store.list_capture_restores(Some(1000)).unwrap().len(), 1);

    // Full destruction chain ending in machine_retirements.
    let res_id = hex_id('3');
    store
        .upsert_destruction_reservation(&DestructionReservationRecord {
            disk_generations: vec![],
            data_volumes: vec![],
            id: res_id.clone(),
            request_id: "d-res".to_owned(),
            actor_uid: 1000,
            machine: m.clone(),
            root: None,
            identity: None,
            lease: None,
            attempt_ids: vec![],
            stage: "held".to_owned(),
            abandon_actor_uid: None,
            created_at: ts(),
            updated_at: ts(),
        })
        .unwrap();
    let mk = |ch: char, req: &str, stage: &str| CleanupRecord {
        id: hex_id(ch),
        machine_id: m.id.clone(),
        actor_uid: 1000,
        request_id: req.to_owned(),
        stage: stage.to_owned(),
        store: None,
        detail: None,
        error_code: None,
        created_at: ts(),
        updated_at: ts(),
    };
    let proc_r = mk('4', "d-proc", "inactive");
    let file_c = mk('5', "d-file", "ready");
    let net_c = mk('6', "d-net", "ready");
    let stor_c = mk('7', "d-stor", "ready");
    let acct_c = mk('8', "d-acct", "ready");
    let mem_c = mk('9', "d-mem", "ready");
    store.upsert_process_retirement(&proc_r, &res_id).unwrap();
    store.upsert_file_cleanup(&file_c, &proc_r.id).unwrap();
    store.upsert_network_cleanup(&net_c, &file_c.id).unwrap();
    store.upsert_storage_cleanup(&stor_c, &net_c.id).unwrap();
    store.upsert_account_cleanup(&acct_c, &stor_c.id).unwrap();
    store.upsert_memory_cleanup(&mem_c, &proc_r.id).unwrap();

    assert!(!store.is_machine_retired(&m.id).unwrap());
    assert_eq!(store.list_live_machines().unwrap().len(), 1);
    store
        .insert_machine_retirement(&MachineRetirement {
            id: hex_id('a'),
            account_cleanup_id: acct_c.id.clone(),
            reservation_id: res_id,
            machine: m.clone(),
            actor_uid: 1000,
            request_id: "d-ret".to_owned(),
            retired_at: Some(ts()),
        })
        .unwrap();
    assert!(store.is_machine_retired(&m.id).unwrap());
    assert!(store.list_live_machines().unwrap().is_empty());
    assert_eq!(store.list_machine_retirements().unwrap().len(), 1);
    assert!(
        store
            .current_application_base()
            .unwrap()
            .publication
            .is_none()
    );
}
