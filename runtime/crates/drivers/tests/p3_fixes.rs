//! Phase 3 driver tests covering Astra findings #2, #5, #8, #10, and #19.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "integration test creates temporary fixtures and asserts outcomes"
)]

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::VecDeque;
    use std::fs;
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use jiff::Timestamp;
    use serde_json::json;
    use sw_compute::{Clock as _, SystemClock};
    use sw_machined_core::error::{CoreError, CoreResult};
    use sw_machined_core::process::{CommandOutput, CommandRunner, CommandSpec};
    use sw_machined_core::wire::{
        ArtifactDescription, HostIdentityRecord, LaunchAttempt, LaunchProcess, LaunchReviewRecord,
        MachineSpec, PersistentStorageRecord, PersistentVolumeRecord, RootDiskRecord,
        StorageLayoutRecord,
    };
    use sw_machined_drivers::{
        DEFAULT_STORAGE_POOL, FirecrackerLaunchDriver, LaunchDriver, StorageDriver,
        ZfsStorageDriver, current_host_boot_id, jail_api_socket_path, jail_root_path,
        jail_vsock_socket_path, vm_unit_name,
    };

    #[derive(Debug, Clone)]
    struct RecordedCall {
        program: String,
        args: Vec<String>,
        timeout: Option<Duration>,
    }

    #[derive(Debug, Default)]
    struct RecordingRunner {
        calls: Mutex<Vec<RecordedCall>>,
        replies: Mutex<VecDeque<CommandOutput>>,
    }

    impl RecordingRunner {
        fn push_ok(&self, stdout: impl Into<Vec<u8>>) {
            self.replies.lock().unwrap().push_back(CommandOutput {
                code: 0,
                success: true,
                stdout: stdout.into(),
                stderr: Vec::new(),
            });
        }
        fn push_err(&self, code: i32, stdout: impl Into<Vec<u8>>, stderr: impl Into<Vec<u8>>) {
            self.replies.lock().unwrap().push_back(CommandOutput {
                code,
                success: false,
                stdout: stdout.into(),
                stderr: stderr.into(),
            });
        }
        fn calls(&self) -> Vec<RecordedCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, spec: &CommandSpec) -> CoreResult<CommandOutput> {
            let args = spec
                .args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            self.calls.lock().unwrap().push(RecordedCall {
                program: spec.program.clone(),
                args,
                timeout: spec.timeout,
            });
            self.replies.lock().unwrap().pop_front().ok_or_else(|| {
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
    fn sha(ch: char) -> String {
        ch.to_string().repeat(64)
    }

    fn write_frame(stream: &mut std::os::unix::net::UnixStream, kind: u8, payload: &[u8]) {
        let mut hdr = [0u8; 5];
        hdr[0] = kind;
        hdr[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        stream.write_all(&hdr).unwrap();
        if !payload.is_empty() {
            stream.write_all(payload).unwrap();
        }
        stream.flush().unwrap();
    }

    fn read_frame(stream: &mut std::os::unix::net::UnixStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).unwrap();
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut buf = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut buf).unwrap();
        }
        (hdr[0], buf)
    }

    fn active_unit_output(pid: u32) -> String {
        format!(
            "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID={pid}\n\
             Job=0\nInvocationID={}\nControlGroup=/system.slice/test.service\nMemoryCurrent=4096\n",
            id('9')
        )
    }

    fn sample_attempt(
        state_dir: &std::path::Path,
        machine_id: &str,
        attempt_id: &str,
        boot_id: &str,
    ) -> LaunchAttempt {
        LaunchAttempt {
            resume_generation_id: None,
            id: attempt_id.to_owned(),
            machine_id: machine_id.to_owned(),
            request_id: id('1'),
            actor_uid: 1000,
            mode: "machine".to_owned(),
            stage: "planned".to_owned(),
            desired: "running".to_owned(),
            host_boot_id: boot_id.to_owned(),
            plan: Some(LaunchReviewRecord {
                pool_name: Some(DEFAULT_STORAGE_POOL.to_owned()),
                machine_id: machine_id.to_owned(),
                review_id: attempt_id.to_owned(),
                identity: Some(HostIdentityRecord {
                    machine_id: machine_id.to_owned(),
                    name: format!("sw-vm-{}", &machine_id[..16]),
                    uid: 200_001,
                    gid: 200_001,
                    stage: "ready".to_owned(),
                    actor_uid: 1000,
                    created_at: ts(),
                    updated_at: ts(),
                    error_code: None,
                }),
                spec: MachineSpec {
                    name: "box".to_owned(),
                    cpus: 2,
                    memory_mib: 512,
                    disk_gib: 10,
                    guest_identity: Some(1),
                    ..MachineSpec::default()
                },
                root: Some(RootDiskRecord {
                    clone_source: None,
                    id: id('4'),
                    machine_id: machine_id.to_owned(),
                    store_id: id('a'),
                    generation_id: None,
                    template_id: id('2'),
                    capacity_bytes: 10 << 30,
                    stage: "ready".to_owned(),
                    guid: Some("8888".to_owned()),
                    origin_guid: "7777".to_owned(),
                    actor_uid: 1000,
                    created_at: ts(),
                    updated_at: ts(),
                    error_code: None,
                }),
                storage_layout: Some(Box::new(StorageLayoutRecord {
                    id: id('5'),
                    machine_id: machine_id.to_owned(),
                    previous_layout_id: None,
                    actor_uid: 1000,
                    request_id: id('1'),
                    storage: PersistentStorageRecord {
                        layout: 1,
                        machine_id: machine_id.to_owned(),
                        volumes: vec![
                            PersistentVolumeRecord {
                                key: Some("root".to_owned()),
                                id: id('4'),
                                role: "root".to_owned(),
                                store_id: id('a'),
                                guid: "8888".to_owned(),
                                bytes: 10 << 30,
                            },
                            PersistentVolumeRecord {
                                key: Some("data".to_owned()),
                                id: id('6'),
                                role: "data".to_owned(),
                                store_id: id('a'),
                                guid: "9999".to_owned(),
                                bytes: 4 << 30,
                            },
                        ],
                    },
                    published_at: ts(),
                })),
                network: Some(json!({"tap": "swtap0", "mac": "02:00:00:00:00:10"})),
                kernel: Some(ArtifactDescription {
                    kind: "kernel".to_owned(),
                    manifest_sha256: sha('b'),
                    architecture: "amd64".to_owned(),
                    guest_user: None,
                    kernel_release: Some("6.1.0".to_owned()),
                    runtime_version: None,
                    files: Vec::new(),
                }),
                vmm: Some(ArtifactDescription {
                    kind: "vmm".to_owned(),
                    manifest_sha256: sha('c'),
                    architecture: "amd64".to_owned(),
                    guest_user: None,
                    kernel_release: None,
                    runtime_version: Some("1.10.0".to_owned()),
                    files: Vec::new(),
                }),
                jail_root: Some(jail_root_path(state_dir, attempt_id).display().to_string()),
                api_socket: Some(
                    jail_api_socket_path(state_dir, attempt_id)
                        .display()
                        .to_string(),
                ),
                vsock_socket: Some(
                    jail_vsock_socket_path(state_dir, attempt_id)
                        .display()
                        .to_string(),
                ),
                unit_name: None,
                unit: None,
                boot_config: None,
                outstanding: Vec::new(),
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
    fn zfs_template_loads_image_before_bootstrap_and_rollback_is_non_recursive() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("rootfs.ext4");
        fs::write(&img, b"non-empty-ext4-image").unwrap();
        let empty = tmp.path().join("empty.ext4");
        fs::write(&empty, b"").unwrap();

        let runner = Arc::new(RecordingRunner::default());
        let zfs = ZfsStorageDriver::new(tmp.path(), Arc::clone(&runner) as _);
        let pool = DEFAULT_STORAGE_POOL;
        let ds = format!("{pool}/images/{}", id('2'));

        // Empty image must be rejected before running any zfs command.
        assert!(
            zfs.create_template(pool, &id('a'), &id('2'), &sha('1'), &empty, 4096)
                .is_err()
        );
        assert!(runner.calls().is_empty());

        // Successful template create: zfs create -> dd (600s) -> get guid -> zfs snapshot @bootstrap -> get guid.
        runner.push_ok("");
        runner.push_ok("");
        runner.push_ok("guid\t111\t-\n");
        runner.push_ok("");
        runner.push_ok("guid\t222\t-\n");
        let info = zfs
            .create_template(pool, &id('a'), &id('2'), &sha('1'), &img, 4096)
            .unwrap();
        assert_eq!(info.dataset, ds);
        assert_eq!(info.snapshot_guid.as_deref(), Some("222"));

        let calls = runner.calls();
        assert_eq!(calls[0].program, "/usr/sbin/zfs");
        assert_eq!(calls[0].args[0], "create");
        assert_eq!(calls[0].timeout, Some(Duration::from_secs(120)));
        assert_eq!(calls[1].program, "/usr/bin/dd");
        assert_eq!(calls[1].timeout, Some(Duration::from_secs(600)));
        assert!(
            calls[1]
                .args
                .iter()
                .any(|a| a == &format!("of=/dev/zvol/{ds}"))
        );
        assert_eq!(calls[3].args, vec!["snapshot", &format!("{ds}@bootstrap")]);

        // If dd fails, zvol is destroyed and NO snapshot is created.
        let runner2 = Arc::new(RecordingRunner::default());
        let zfs2 = ZfsStorageDriver::new(tmp.path(), Arc::clone(&runner2) as _);
        runner2.push_ok(""); // zfs create
        runner2.push_err(1, "", "I/O error"); // dd fails
        runner2.push_ok(""); // cleanup destroy
        assert!(
            zfs2.create_template(pool, &id('a'), &id('2'), &sha('1'), &img, 4096)
                .is_err()
        );
        let calls2 = runner2.calls();
        assert!(
            calls2
                .iter()
                .all(|c| c.args.first().map(String::as_str) != Some("snapshot"))
        );
        assert_eq!(calls2.last().unwrap().args, vec!["destroy", "-r", &ds]);

        // Rollback must NEVER pass -r and normalizes bare IDs to @forge-<id>.
        let vol = format!("{pool}/machines/{}", id('4'));
        runner.push_ok("");
        zfs.rollback_zvol(pool, &vol, "cp1").unwrap();
        let rb = runner.calls().pop().unwrap();
        assert_eq!(rb.program, "/usr/sbin/zfs");
        assert_eq!(rb.args, vec!["rollback", &format!("{vol}@forge-cp1")]);
        assert!(!rb.args.iter().any(|a| a == "-r"));

        // Destroy snapshot is non-recursive; list_snapshots uses createtxg order.
        runner.push_ok("");
        zfs.destroy_snapshot(pool, &vol, "forge-cp1").unwrap();
        assert_eq!(
            runner.calls().pop().unwrap().args,
            vec!["destroy", &format!("{vol}@forge-cp1")]
        );
        runner.push_ok(format!("{vol}@forge-cp1\n{vol}@forge-cp2\n"));
        let snaps = zfs.list_snapshots(pool, &vol).unwrap();
        assert_eq!(
            snaps,
            vec![format!("{vol}@forge-cp1"), format!("{vol}@forge-cp2")]
        );
        runner.push_ok(format!("{vol}@forge-cp1\n"));
        assert!(zfs.snapshot_exists(pool, &vol, "cp1").unwrap());
    }

    #[test]
    fn firecracker_prepare_and_start_stages_artifacts_boot_json_and_unit() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let unit_dir = tmp.path().join("units");
        let zvol_root = tmp.path().join("zvol");
        let mid = id('3');
        let aid = id('c');

        let kdir = state_dir.join("artifacts/objects/kernel").join(sha('b'));
        let vdir = state_dir.join("artifacts/objects/vmm").join(sha('c'));
        let devdir = zvol_root.join(DEFAULT_STORAGE_POOL).join("machines");
        fs::create_dir_all(&kdir).unwrap();
        fs::create_dir_all(&vdir).unwrap();
        fs::create_dir_all(&devdir).unwrap();
        fs::write(kdir.join("kernel"), b"vmlinux").unwrap();
        fs::write(vdir.join("firecracker"), b"fc-bin").unwrap();
        fs::write(devdir.join(id('4')), b"root").unwrap();
        fs::write(devdir.join(id('6')), b"data").unwrap();

        let runner = Arc::new(RecordingRunner::default());
        let drv = FirecrackerLaunchDriver::new(&state_dir, Arc::clone(&runner) as _)
            .with_unit_dir(&unit_dir)
            .with_zvol_dev_root(&zvol_root);

        let mut bad = sample_attempt(
            &state_dir,
            &mid,
            &aid,
            "00000000-0000-0000-0000-000000000001",
        );
        bad.plan.as_mut().unwrap().api_socket = Some(
            jail_root_path(&state_dir, &aid)
                .join("run/firecracker.socket")
                .display()
                .to_string(),
        );
        assert!(drv.prepare_attempt(&bad).is_err());

        let attempt = sample_attempt(
            &state_dir,
            &mid,
            &aid,
            "00000000-0000-0000-0000-000000000001",
        );
        runner.push_ok(""); // daemon-reload
        runner.push_ok(""); // start
        drv.prepare_attempt(&attempt).unwrap();
        drv.start_attempt(&attempt).unwrap();

        let jail = jail_root_path(&state_dir, &aid);
        assert!(jail.join("kernel").is_file());
        assert!(jail.join("firecracker").is_file());
        let boot: serde_json::Value =
            serde_json::from_slice(&fs::read(jail.join("boot.json")).unwrap()).unwrap();
        assert_eq!(boot["boot-source"]["kernel_image_path"], "/kernel");
        let drives = boot["drives"].as_array().unwrap();
        assert_eq!(drives.len(), 2);
        assert_eq!(drives[0]["is_root_device"], true);
        assert_eq!(drives[1]["path_on_host"], "/vdb");
        assert_eq!(boot["network-interfaces"][0]["host_dev_name"], "swtap0");

        let unit_name = vm_unit_name(&mid, &aid);
        let unit_text = fs::read_to_string(unit_dir.join(&unit_name)).unwrap();
        assert!(unit_text.contains("internal vmm-launch"));

        let calls = runner.calls();
        assert_eq!(calls[0].args, vec!["daemon-reload"]);
        assert_eq!(calls[0].timeout, Some(Duration::from_secs(30)));
        assert_eq!(calls[1].args, vec!["start", "--", &unit_name]);
        assert_eq!(calls[1].timeout, Some(Duration::from_secs(30)));
    }

    #[test]
    fn probe_unit_error_handling_vsock_ping_and_graceful_shutdown() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let mid = id('3');
        let aid = id('c');
        let boot_id = current_host_boot_id().unwrap();
        let attempt = sample_attempt(&state_dir, &mid, &aid, &boot_id);
        let unit_name = vm_unit_name(&mid, &aid);

        let runner = Arc::new(RecordingRunner::default());
        let drv = FirecrackerLaunchDriver::new(&state_dir, Arc::clone(&runner) as _);

        // Non-zero systemctl show with empty stdout MUST error (not report inactive).
        runner.push_err(1, "", "Failed to connect to bus");
        assert!(drv.probe_unit(&unit_name).is_err());

        // LoadState=not-found is treated as inactive.
        runner.push_err(1, "LoadState=not-found\nMainPID=0\nJob=0\n", "");
        assert!(!drv.probe_unit(&unit_name).unwrap().active);

        // Active unit with pid > 0 but NO vsock listener MUST report control_ready = false.
        runner.push_ok(active_unit_output(4321));
        let obs = drv.observe_attempt(&attempt).unwrap();
        assert!(!obs.inactive);
        assert!(!obs.control_ready);
        assert_eq!(obs.pid, Some(4321));

        // Active unit WITH vsock answering ping reports control_ready = true and guest identity.
        let jail = jail_root_path(&state_dir, &aid);
        fs::create_dir_all(&jail).unwrap();
        let vsock = jail_vsock_socket_path(&state_dir, &aid);
        let listener = UnixListener::bind(&vsock).unwrap();
        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let (mut s, _) = listener.accept().unwrap();
                let mut line = [0u8; 32];
                let n = s.read(&mut line).unwrap();
                assert_eq!(&line[..n], b"CONNECT 1024\n");
                s.write_all(b"OK 5000\n").unwrap();
                let (kind, payload) = read_frame(&mut s);
                assert_eq!(kind, 1);
                let req: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                assert_eq!(req["method"], "ping");
                let ready = json!({"protocol": 1, "version": "guest-9", "boot_id": "g-boot-1"});
                write_frame(&mut s, 7, &serde_json::to_vec(&ready).unwrap());
            });
            runner.push_ok(active_unit_output(4321));
            let obs = drv.observe_attempt(&attempt).unwrap();
            server.join().unwrap();
            assert!(obs.control_ready);
            assert_eq!(obs.guest_boot_id.as_deref(), Some("g-boot-1"));
            assert_eq!(obs.guest_version.as_deref(), Some("guest-9"));
            assert_eq!(obs.guest_protocol, Some(1));
        });

        // request_guest_shutdown sends poweroff over vsock without calling systemctl stop.
        let calls_before = runner.calls().len();
        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let (mut s, _) = listener.accept().unwrap();
                let mut line = [0u8; 32];
                let _ = s.read(&mut line).unwrap();
                s.write_all(b"OK 5001\n").unwrap();
                let (kind, payload) = read_frame(&mut s);
                assert_eq!(kind, 1);
                let req: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                assert_eq!(req["method"], "exec");
                assert_eq!(req["argv"][1], "poweroff");
                let ready = json!({"protocol": 1, "version": "guest-9", "boot_id": "g-boot-1"});
                write_frame(&mut s, 7, &serde_json::to_vec(&ready).unwrap());
                let _ = read_frame(&mut s); // input end
                write_frame(&mut s, 6, b"0");
            });
            runner.push_ok(active_unit_output(4321));
            drv.request_guest_shutdown(&attempt).unwrap();
            server.join().unwrap();
        });
        assert_eq!(runner.calls().len(), calls_before + 1); // only systemctl show

        // Force stop calls systemctl stop directly.
        runner.push_ok("");
        drv.stop_attempt(&attempt, true).unwrap();
        assert_eq!(
            runner.calls().pop().unwrap().args,
            vec!["stop", "--", &unit_name]
        );
    }
}
