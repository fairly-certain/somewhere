//! End-to-end tests for `HostDrivers::fake()` and `BrokerRelayManager` security invariants.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use jiff::Timestamp;
use sw_compute::{Clock as _, SystemClock};
use sw_machined_core::wire::{
    HostIdentityRecord, LaunchAttempt, LaunchProcess, LaunchReviewRecord, Machine, MachineSpec,
    NetworkLeaseRecord, NetworkRequest, NetworkTopologyRecord, StoragePoolRecord, StorageRequest,
};
#[cfg(target_os = "linux")]
use sw_machined_drivers::{
    BROKER_SOCKET_NAME, BROKER_VSOCK_PORT, BrokerRelayManager, BrokerRelaySpec,
    dial_broker_channel, open_relay,
};
use sw_machined_drivers::{
    HostDrivers, PersistentVolumeSpec, StorageInspection, check_channel_directory,
};
#[cfg(target_os = "linux")]
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
#[cfg(target_os = "linux")]
use tokio::net::UnixListener;

fn ts() -> Timestamp {
    SystemClock.now()
}

fn id(ch: char) -> String {
    ch.to_string().repeat(32)
}

fn sha(ch: char) -> String {
    ch.to_string().repeat(64)
}

fn sample_store() -> StoragePoolRecord {
    StoragePoolRecord {
        pool_name: Some("forge".to_owned()),
        id: id('a'),
        request: StorageRequest {
            capacity_gib: 100,
            state_quota_gib: 10,
        },
        stage: "ready".to_owned(),
        backing: Default::default(),
        guid: None,
        datasets: Default::default(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    }
}

fn sample_attempt(machine_id: &str, attempt_id: &str) -> LaunchAttempt {
    LaunchAttempt {
        resume_generation_id: None,
        id: attempt_id.to_owned(),
        machine_id: machine_id.to_owned(),
        request_id: id('1'),
        actor_uid: 1000,
        mode: "machine".to_owned(),
        stage: "planned".to_owned(),
        desired: "running".to_owned(),
        host_boot_id: "00000000-0000-0000-0000-000000000001".to_owned(),
        plan: Some(LaunchReviewRecord {
            spec: MachineSpec {
                name: "dev".to_owned(),
                cpus: 2,
                memory_mib: 512,
                disk_gib: 10,
                ..MachineSpec::default()
            },
            ..LaunchReviewRecord::default()
        }),
        process: LaunchProcess::default(),
        forced_stop: false,
        stop_actor_uid: None,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    }
}

#[test]
fn fake_drivers_full_storage_lifecycle() {
    let drivers = HostDrivers::fake();
    let store = sample_store();
    let pool = "forge";
    assert!(drivers.storage.inspect_pool(pool, &store).is_err());

    let obs = drivers.storage.init_pool(pool, &store).unwrap();
    assert_eq!(obs.health, "ONLINE");
    let ds = drivers.storage.ensure_datasets(pool, &store).unwrap();
    assert_eq!(ds.len(), 3);

    let tpl = drivers
        .storage
        .create_template(
            pool,
            &store.id,
            &id('2'),
            &sha('1'),
            Path::new("/fake/rootfs.ext4"),
            10 << 30,
        )
        .unwrap();
    let snap = format!("{}@bootstrap", tpl.dataset);
    let cloned = drivers
        .storage
        .clone_snapshot(pool, &snap, &store.id, &id('3'), &id('4'), "root", 20 << 30)
        .unwrap();
    assert_eq!(cloned.origin_guid, tpl.snapshot_guid.unwrap());
    assert_eq!(
        drivers.storage.get_guid(&cloned.dataset).unwrap(),
        cloned.guid
    );

    let snap_guid = drivers
        .storage
        .snapshot_zvol(pool, &cloned.dataset, "cp1")
        .unwrap();
    assert!(!snap_guid.is_empty());
    assert!(
        drivers
            .storage
            .snapshot_exists(pool, &cloned.dataset, "cp1")
            .unwrap()
    );
    assert!(
        drivers
            .storage
            .snapshot_exists(pool, &cloned.dataset, "forge-cp1")
            .unwrap()
    );
    assert_eq!(
        drivers
            .storage
            .list_snapshots(pool, &cloned.dataset)
            .unwrap(),
        vec![format!("{}@forge-cp1", cloned.dataset)]
    );
    drivers
        .storage
        .rollback_zvol(pool, &cloned.dataset, "cp1")
        .unwrap();
    drivers
        .storage
        .destroy_snapshot(pool, &cloned.dataset, "forge-cp1")
        .unwrap();
    assert!(
        !drivers
            .storage
            .snapshot_exists(pool, &cloned.dataset, "cp1")
            .unwrap()
    );

    drivers
        .storage
        .inspect_persistent_storage(
            pool,
            &store,
            &StorageInspection {
                machine_id: id('3'),
                store_id: store.id.clone(),
                volumes: vec![PersistentVolumeSpec {
                    id: id('4'),
                    key: "root".to_owned(),
                    role: "root".to_owned(),
                    store_id: store.id.clone(),
                    guid: cloned.guid.clone(),
                    bytes: 20 << 30,
                }],
            },
        )
        .unwrap();

    drivers
        .storage
        .destroy_dataset(pool, &cloned.dataset)
        .unwrap();
    drivers.storage.destroy_template(pool, &id('2')).unwrap();
    assert!(drivers.storage.get_guid(&cloned.dataset).is_err());
}

#[test]
fn fake_drivers_identity_network_and_vm_lifecycle() {
    let drivers = HostDrivers::fake();
    let machine_id = id('b');

    let (name, uid, gid) = drivers
        .identities
        .allocate_identity(&machine_id, None)
        .unwrap();
    assert!(name.starts_with("sw-vm-"));
    let rec = HostIdentityRecord {
        machine_id: machine_id.clone(),
        name,
        uid,
        gid,
        stage: "planned".to_owned(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    drivers.identities.ensure_identity(&rec).unwrap();
    assert_eq!(
        drivers.identities.inspect_identity(&rec).unwrap(),
        Some((uid, gid))
    );
    let ev = drivers.identities.review_cleanup(&rec).unwrap();
    drivers.identities.remove_identity(&rec, &ev).unwrap();
    assert_eq!(drivers.identities.inspect_identity(&rec).unwrap(), None);

    let net_snap = drivers.network.snapshot_network().unwrap();
    let plan = drivers
        .network
        .plan_bridge(
            &NetworkRequest {
                subnet: String::new(),
                mtu: 0,
            },
            None,
            &net_snap,
        )
        .unwrap();
    let topo = NetworkTopologyRecord {
        id: id('5'),
        spec: NetworkRequest {
            subnet: plan.subnet,
            mtu: plan.mtu,
        },
        gateway: plan.gateway,
        bridge: "swbr0".to_owned(),
        bridge_mac: "02:00:00:00:00:01".to_owned(),
        bridge_index: 0,
        carrier_index: 0,
        host_boot_id: plan.host_boot_id,
        stage: "planned".to_owned(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    let idx = drivers.network.init_bridge(&topo, &[]).unwrap();
    assert!(idx > 0);
    drivers.network.inspect_bridge(&topo, &[]).unwrap();
    let lease = NetworkLeaseRecord {
        id: id('6'),
        network_id: topo.id.clone(),
        machine_id: machine_id.clone(),
        name: "dev".to_owned(),
        address: "172.31.240.10".to_owned(),
        mac: "02:00:00:00:00:10".to_owned(),
        tap: "swtap0".to_owned(),
        tap_index: 0,
        uid,
        gid,
        host_boot_id: topo.host_boot_id.clone(),
        stage: "reserved".to_owned(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    assert!(drivers.network.attach_tap(&topo, &lease).unwrap() > 0);
    let fw = drivers
        .network
        .plan_firewall(&topo, std::slice::from_ref(&lease))
        .unwrap();
    let applied = drivers.network.apply_firewall(&fw, &[]).unwrap();
    assert_eq!(applied, fw.policy_sha256);
    let dns = drivers
        .network
        .plan_dnsmasq(&topo, std::slice::from_ref(&lease), "gen1")
        .unwrap();
    let dns_obs = drivers.network.sync_dnsmasq(&dns).unwrap();
    assert_eq!(dns_obs.config_sha256, dns.config_sha256);
    let rplan = drivers.network.plan_resolver(&topo, &dns).unwrap();
    let robs = drivers
        .network
        .sync_resolver(&rplan, &topo, std::slice::from_ref(&lease))
        .unwrap();
    assert_eq!(robs.dns_generation, "gen1");
    drivers.network.detach_tap(&topo, &lease).unwrap();

    let attempt = sample_attempt(&machine_id, &id('c'));
    drivers.launcher.prepare_attempt(&attempt).unwrap();
    drivers.launcher.start_attempt(&attempt).unwrap();
    let obs = drivers.launcher.observe_attempt(&attempt).unwrap();
    assert!(obs.control_ready);
    assert!(obs.pid.is_some());
    assert!(drivers.launcher.read_boot_log(&attempt).unwrap().available);

    drivers.snapshots.pause_vm(&attempt).unwrap();
    let paused = drivers.launcher.observe_attempt(&attempt).unwrap();
    assert!(!paused.control_ready);
    let cap = drivers
        .snapshots
        .create_snapshot(&attempt, &id('d'), &id('e'))
        .unwrap();
    assert_eq!(cap.id, id('d'));

    drivers.launcher.request_guest_shutdown(&attempt).unwrap();
    let exit = drivers.launcher.read_exit_status(&attempt).unwrap();
    assert!(exit.available);
    assert_eq!(exit.code.as_deref(), Some("exited"));

    drivers
        .snapshots
        .load_snapshot(
            &attempt,
            &id('7'),
            Path::new(&cap.memory.path),
            Path::new(&cap.state.path),
        )
        .unwrap();
    drivers.snapshots.resume_vm(&attempt).unwrap();
    assert!(
        drivers
            .launcher
            .observe_attempt(&attempt)
            .unwrap()
            .control_ready
    );
    drivers.snapshots.sync_guest_clock(&attempt).unwrap();
    drivers
        .snapshots
        .remove_memory_capture(&id('d'), Some(&attempt.id))
        .unwrap();
    drivers.launcher.cleanup_attempt(&attempt).unwrap();
    assert!(drivers.launcher.observe_attempt(&attempt).unwrap().inactive);
}

#[test]
fn broker_channel_directory_refuses_unsafe_dirs() {
    let uid = rustix::process::geteuid().as_raw();
    let tmp = tempfile::tempdir().unwrap();

    let good = tmp.path().join("good");
    fs::create_dir(&good).unwrap();
    fs::set_permissions(&good, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(check_channel_directory(&good, uid).is_ok());

    let grp = tmp.path().join("group-writable");
    fs::create_dir(&grp).unwrap();
    fs::set_permissions(&grp, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(check_channel_directory(&grp, uid).is_err());

    let world = tmp.path().join("world-writable");
    fs::create_dir(&world).unwrap();
    fs::set_permissions(&world, fs::Permissions::from_mode(0o757)).unwrap();
    assert!(check_channel_directory(&world, uid).is_err());

    let link = tmp.path().join("symlink");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    assert!(check_channel_directory(&link, uid).is_err());

    assert!(check_channel_directory(&good, uid.wrapping_add(1)).is_err());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn broker_relay_splices_and_verifies_peercred() {
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    let tmp = tempfile::tempdir().unwrap();
    let channel = tmp.path().join("channel");
    let jail = tmp.path().join("jail");
    let staging = tmp.path().join("staging");
    fs::create_dir(&channel).unwrap();
    fs::set_permissions(&channel, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(&jail).unwrap();
    fs::set_permissions(&jail, fs::Permissions::from_mode(0o700)).unwrap();

    let broker_sock = channel.join(BROKER_SOCKET_NAME);
    let broker_listener = UnixListener::bind(&broker_sock).unwrap();
    let mut echo_tasks = tokio::task::JoinSet::new();
    echo_tasks.spawn(async move {
        if let Ok((mut s, _)) = broker_listener.accept().await {
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        }
    });

    // Wrong UID must be refused by SO_PEERCRED / fstat check.
    assert!(
        dial_broker_channel(&channel, uid.wrapping_add(1))
            .await
            .is_err()
    );

    // Direct open_relay test checks atomic placement and mode.
    let (l, p) = open_relay(&jail, &staging, "direct", uid, gid, BROKER_VSOCK_PORT).unwrap();
    assert_eq!(p, jail.join(format!("v.sock_{BROKER_VSOCK_PORT}")));
    drop(l);
    fs::remove_file(&p).unwrap();

    // Full BrokerRelayManager splice test.
    let mgr = BrokerRelayManager::new();
    let spec = BrokerRelaySpec {
        attempt_id: id('f'),
        machine_id: id('8'),
        jail_root: jail.clone(),
        staging_dir: staging,
        channel_dir: channel,
        actor_uid: uid,
        vm_uid: uid,
        vm_gid: gid,
        port: BROKER_VSOCK_PORT,
    };
    mgr.sync_relays(&[spec]).unwrap();
    assert_eq!(mgr.active_count(), 1);

    let relay_path = jail.join(format!("v.sock_{BROKER_VSOCK_PORT}"));
    let mut client = tokio::net::UnixStream::connect(&relay_path).await.unwrap();
    client.write_all(b"ping-broker").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"ping-broker");

    mgr.close_all();
    assert_eq!(mgr.active_count(), 0);
    assert!(!relay_path.exists());
    echo_tasks.abort_all();
    let _ = echo_tasks.join_next().await;
}

#[allow(dead_code)]
fn _machine_type_check(_: Machine) {}
