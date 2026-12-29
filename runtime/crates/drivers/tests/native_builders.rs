//! Unit tests for native driver command builders, parsers, and Firecracker HTTP socket client.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::json;
use sw_compute::{Clock as _, SystemClock};
use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::process::{CommandOutput, CommandRunner, CommandSpec};
#[cfg(target_os = "linux")]
use sw_machined_core::wire::HostIdentityRecord;
use sw_machined_core::wire::{
    Machine, MachineSpec, NetworkLeaseRecord, NetworkRequest, NetworkTopologyRecord,
    StoragePoolRecord, StorageRequest,
};
use sw_machined_drivers::{
    DISK_MACHINE_PROPERTY, DISK_RESOURCE_PROPERTY, FirecrackerLaunchDriver,
    FirecrackerSnapshotDriver, NativeNetworkDriver, NetworkBlocker, NetworkSnapshot,
    STORAGE_OWNER_PROPERTY, STORAGE_ROLE_PROPERTY, ZfsStorageDriver,
};
#[cfg(target_os = "linux")]
use sw_machined_drivers::{IdentityDriver, NativeIdentityDriver, StorageDriver};

#[derive(Debug, Default)]
struct MockRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
    replies: Mutex<VecDeque<CommandOutput>>,
}

impl MockRunner {
    fn push_ok(&self, stdout: impl Into<Vec<u8>>) {
        self.replies
            .lock()
            .expect("mock replies lock")
            .push_back(CommandOutput {
                code: 0,
                success: true,
                stdout: stdout.into(),
                stderr: Vec::new(),
            });
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn push_err(&self, code: i32, stderr: impl Into<Vec<u8>>) {
        self.replies
            .lock()
            .expect("mock replies lock")
            .push_back(CommandOutput {
                code,
                success: false,
                stdout: Vec::new(),
                stderr: stderr.into(),
            });
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().expect("mock calls lock").clone()
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, spec: &CommandSpec) -> CoreResult<CommandOutput> {
        let args = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        self.calls
            .lock()
            .expect("mock calls lock")
            .push((spec.program.clone(), args));
        self.replies
            .lock()
            .expect("mock replies lock")
            .pop_front()
            .ok_or_else(|| {
                CoreError::process("MOCK_EMPTY", format!("no reply for {}", spec.program))
            })
    }

    fn run_status(&self, spec: &CommandSpec) -> CoreResult<i32> {
        Ok(self.run(spec)?.code)
    }
}

fn ts() -> Timestamp {
    SystemClock.now()
}

fn id(ch: char) -> String {
    ch.to_string().repeat(32)
}

#[test]
fn zfs_parsers_and_command_builders() {
    let list_out = "forge\t12345\t10737418240\t1048576\t10736369664\tONLINE\ton\n";
    let obs = ZfsStorageDriver::parse_pool_list("forge", list_out)
        .unwrap()
        .unwrap();
    assert_eq!(obs.guid, "12345");
    assert_eq!(obs.auto_trim, "on");
    assert!(
        ZfsStorageDriver::parse_pool_list("other", list_out)
            .unwrap()
            .is_none()
    );

    let bad_health = "forge\t12345\t100\t10\t90\tDEGRADED\ton\n";
    assert!(ZfsStorageDriver::parse_pool_list("forge", bad_health).is_err());

    let props = ZfsStorageDriver::parse_properties(
        "guid\t999\t-\nvolsize\t21474836480\tlocal\n",
        &["guid", "volsize"],
    )
    .unwrap();
    assert_eq!(props["guid"].0, "999");

    let runner = Arc::new(MockRunner::default());
    let zfs = ZfsStorageDriver::new("/var/lib/sw-machined", Arc::clone(&runner) as _);
    let store = StoragePoolRecord {
        pool_name: Some("forge".to_owned()),
        id: id('a'),
        request: StorageRequest {
            capacity_gib: 10,
            state_quota_gib: 2,
        },
        stage: "ready".to_owned(),
        backing: Default::default(),
        guid: Some("12345".to_owned()),
        datasets: Default::default(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    let backing = format!("/var/lib/sw-machined/storage/pool-{}.img", store.id);
    runner.push_ok(list_out);
    runner.push_ok(format!(
        "{STORAGE_OWNER_PROPERTY}\t{}\tlocal\n\
         canmount\toff\tlocal\n\
         mountpoint\tnone\tlocal\n\
         compression\tlz4\tlocal\n\
         sync\tstandard\tlocal\n\
         exec\toff\tlocal\n\
         setuid\toff\tlocal\n\
         devices\toff\tlocal\n\
         readonly\toff\tlocal\n",
        store.id
    ));
    runner.push_ok(format!(
        "  pool: forge\n\
         config:\n\n\
         \tNAME\tSTATE\tREAD\tWRITE\tCKSUM\n\
         \tforge\tONLINE\t0\t0\t0\n\
         \t  {backing}\tONLINE\t0\t0\t0\n\n\
         errors: No known data errors\n"
    ));

    #[cfg(target_os = "linux")]
    {
        let inspected = zfs.inspect_pool("forge", &store).unwrap();
        assert_eq!(inspected.guid, "12345");

        runner.push_ok("");
        runner.push_ok("guid\t777\t-\nvolsize\t4096\tlocal\n");
        let vol = zfs
            .create_zvol("forge", &store.id, &id('3'), &id('4'), "data", 4096)
            .unwrap();
        assert_eq!(vol.guid, "777");
        let calls = runner.calls();
        assert!(calls.iter().any(|(bin, args)| {
            bin == "/usr/sbin/zfs"
                && args.first().map(String::as_str) == Some("create")
                && args.iter().any(|a| a.starts_with(DISK_RESOURCE_PROPERTY))
                && args.iter().any(|a| a.starts_with(DISK_MACHINE_PROPERTY))
                && args.iter().any(|a| a.starts_with(STORAGE_ROLE_PROPERTY))
        }));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = zfs;
        let _ = (
            DISK_MACHINE_PROPERTY,
            DISK_RESOURCE_PROPERTY,
            STORAGE_ROLE_PROPERTY,
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn native_identity_ensure_and_remove_commands() {
    let runner = Arc::new(MockRunner::default());
    let drv = NativeIdentityDriver::new(Arc::clone(&runner) as _);
    let mid = id('b');
    let name = format!("sw-vm-{}", &mid[..16]);
    let rec = HostIdentityRecord {
        machine_id: mid.clone(),
        name: name.clone(),
        uid: 200_123,
        gid: 200_123,
        stage: "planned".to_owned(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    runner.push_err(2, ""); // inspect passwd -> absent
    runner.push_err(2, ""); // lookup group -> absent
    runner.push_ok(""); // groupadd
    runner.push_ok(""); // useradd
    drv.ensure_identity(&rec).unwrap();

    let calls = runner.calls();
    assert!(
        calls
            .iter()
            .any(|(b, a)| b == "/usr/sbin/groupadd" && a.contains(&"200123".to_owned()))
    );
    assert!(
        calls
            .iter()
            .any(|(b, a)| b == "/usr/sbin/useradd" && a.contains(&"--no-create-home".to_owned()))
    );
}

#[test]
fn network_plan_nft_dnsmasq_and_links_parser() {
    let snap = NetworkSnapshot {
        host_boot_id: "00000000-0000-0000-0000-000000000001".to_owned(),
        mtu_limit: 1500,
        links: Vec::new(),
        prefixes: vec![
            NetworkBlocker {
                prefix: "0.0.0.0/1".to_owned(),
                source: "route".to_owned(),
                interface: "wg0".to_owned(),
            },
            NetworkBlocker {
                prefix: "172.31.240.0/24".to_owned(),
                source: "address".to_owned(),
                interface: "docker0".to_owned(),
            },
        ],
    };
    let plan = NativeNetworkDriver::compute_bridge_plan(
        &NetworkRequest {
            subnet: String::new(),
            mtu: 0,
        },
        None,
        &snap,
    )
    .unwrap();
    assert_eq!(plan.subnet, "172.30.240.0/24");
    assert_eq!(plan.gateway, "172.30.240.1");
    assert_eq!(plan.mtu, 1400);

    let topo = NetworkTopologyRecord {
        id: id('5'),
        spec: NetworkRequest {
            subnet: plan.subnet,
            mtu: plan.mtu,
        },
        gateway: plan.gateway,
        bridge: "swbr0".to_owned(),
        bridge_mac: "02:00:00:00:00:01".to_owned(),
        bridge_index: 5,
        carrier_index: 0,
        host_boot_id: plan.host_boot_id,
        stage: "ready".to_owned(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    let lease = NetworkLeaseRecord {
        id: id('6'),
        network_id: topo.id.clone(),
        machine_id: id('3'),
        name: "box".to_owned(),
        address: "172.30.240.10".to_owned(),
        mac: "02:00:00:00:00:10".to_owned(),
        tap: "swtap0".to_owned(),
        tap_index: 6,
        uid: 200_001,
        gid: 200_001,
        host_boot_id: topo.host_boot_id.clone(),
        stage: "ready".to_owned(),
        actor_uid: 1000,
        created_at: ts(),
        updated_at: ts(),
        error_code: None,
    };
    let fw = NativeNetworkDriver::build_nft_plan(&topo, std::slice::from_ref(&lease)).unwrap();
    assert!(fw.nft_json.contains("masquerade"));
    assert!(fw.nft_json.contains("swtap0"));
    assert_eq!(fw.policy_sha256.len(), 64);

    let runner = Arc::new(MockRunner::default());
    let drv = NativeNetworkDriver::new("/var/lib/sw-machined", runner);
    let dns = drv.build_dnsmasq_plan(&topo, &[lease], "gen42").unwrap();
    assert!(
        dns.config
            .contains("txt-record=_forge-generation.forge.test,gen42")
    );
    assert!(
        dns.config
            .contains("dhcp-host=02:00:00:00:00:10,172.30.240.10,box")
    );
    assert!(dns.unit.contains("/var/lib/sw-machined/network/"));

    let links = NativeNetworkDriver::parse_links_json(
        br#"[{"ifindex":2,"ifname":"swbr0","ifalias":"forge:abc:bridge","address":"02:00:00:00:00:01","mtu":1400,"flags":["BROADCAST","UP","LOWER_UP"],"linkinfo":{"info_kind":"bridge"}}]"#,
    )
    .unwrap();
    assert_eq!(links.len(), 1);
    assert!(links[0].up && links[0].carrier && links[0].kind == "bridge");
}

#[test]
fn firecracker_config_and_unit_rendering() {
    let machine = Machine {
        id: id('3'),
        request_id: id('1'),
        owner_uid: 1000,
        created_at: ts(),
        state: "defined".to_owned(),
        spec: MachineSpec {
            guest_identity: Some(1),
            name: "alpha".to_owned(),
            cpus: 4,
            memory_mib: 1024,
            disk_gib: 20,
            ..MachineSpec::default()
        },
        architecture: "amd64".to_owned(),
        guest_user: None,
        guest_protocol: 1,
        runtime_version: "1.10.0".to_owned(),
        kernel_release: "6.1.0".to_owned(),
        vsock_cid: 3,
        mac: "02:00:00:00:00:03".to_owned(),
    };
    let cfg = FirecrackerLaunchDriver::build_boot_config(&machine, "root1", "9999");
    assert_eq!(cfg["machine-config"]["vcpu_count"], 4);
    assert_eq!(cfg["machine-config"]["mem_size_mib"], 1024);
    assert_eq!(cfg["vsock"]["guest_cid"], 3);
    assert!(
        cfg["boot-source"]["boot_args"]
            .as_str()
            .unwrap()
            .contains("sw.identity=1")
    );

    let (unit_name, unit) = FirecrackerLaunchDriver::render_unit(
        std::path::Path::new("/var/lib/sw-machined"),
        "/usr/local/lib/somewhere/runtime/bin/sw-machined",
        &machine,
        &id('a'),
    )
    .unwrap();
    assert_eq!(
        unit_name,
        format!("forge-vm-{}-{}.service", id('3'), id('a'))
    );
    assert!(unit.contains("CPUQuota=400%"));
    assert!(unit.contains("MemoryMax=1152M"));
    assert!(unit.contains("DeviceAllow=/dev/kvm rwm"));

    let bad = FirecrackerLaunchDriver::render_unit(
        std::path::Path::new("relative"),
        "/usr/bin/sw-machined",
        &machine,
        &id('a'),
    );
    assert!(bad.is_err());

    let obs = FirecrackerLaunchDriver::parse_unit_properties(
        b"LoadState=loaded\nActiveState=active\nMainPID=456\nJob=0\nInvocationID=inv1\nControlGroup=/system.slice/x\nMemoryCurrent=12345\n",
    )
    .unwrap();
    assert!(obs.active && !obs.pending);
    assert_eq!(obs.pid, 456);
    assert_eq!(obs.memory_current_bytes, Some(12345));
}

#[test]
fn snapshot_api_request_roundtrip_over_unix_socket() {
    use std::io::{Read as _, Write as _};
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("a.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let res = std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 1024];
            let mut expected_total: Option<usize> = None;
            loop {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head = String::from_utf8_lossy(&raw[..pos]);
                    let content_len = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + content_len);
                }
                if let Some(total) = expected_total
                    && raw.len() >= total
                {
                    break;
                }
            }
            let req = String::from_utf8_lossy(&raw);
            assert!(req.starts_with("PATCH /vm HTTP/1.1\r\n"));
            assert!(req.contains("\"Paused\""));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();
        });
        let resp = FirecrackerSnapshotDriver::api_request(
            &sock,
            "PATCH",
            "/vm",
            Some(&json!({"state": "Paused"})),
        )
        .unwrap();
        server.join().unwrap();
        resp
    });
    assert_eq!(res.0, 204);
    assert!(res.1.is_empty());
}
