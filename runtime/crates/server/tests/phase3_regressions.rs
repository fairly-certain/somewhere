//! Phase 3 Astra review regression tests for `sw-machined-server`.

mod common;

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use common::{TestHarness, raw_http};
use flate2::Compression;
use flate2::write::GzEncoder;
use sw_machined_core::error::CoreError;
use sw_machined_core::fs::{random_hex_id, sha256_hex};
use sw_machined_core::protocol::PROTOCOL_HEADER;
use sw_machined_core::wire::{
    ArtifactDescription, ArtifactFileRecord, DefineMachineRequest, LaunchAttempt, LaunchProcess,
    MachineSpec,
};
use sw_machined_drivers::{FakeLaunchDriver, HostDrivers, LaunchDriver};
use sw_machined_guest::{CONTROL_PORT, GUEST_STREAM_CONTENT_TYPE};
use sw_machined_server::{RuntimeServer, listen_runtime};
use sw_machined_store::RegistryStore;
use sw_provider_firecracker::wire::{CaptureRequest, CloneRequest, RestoreRequest};
use tar::{Builder, Header};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;

#[derive(Debug)]
struct FlakyLaunchDriver {
    inner: FakeLaunchDriver,
    fail_prepare: AtomicBool,
    fail_start: AtomicBool,
    fail_observe: AtomicBool,
    keep_active: AtomicBool,
}

impl FlakyLaunchDriver {
    fn new() -> Self {
        Self {
            inner: FakeLaunchDriver::default(),
            fail_prepare: AtomicBool::new(false),
            fail_start: AtomicBool::new(false),
            fail_observe: AtomicBool::new(false),
            keep_active: AtomicBool::new(false),
        }
    }
}

impl LaunchDriver for FlakyLaunchDriver {
    fn prepare_attempt(&self, a: &LaunchAttempt) -> sw_machined_core::error::CoreResult<()> {
        if self.fail_prepare.swap(false, Ordering::SeqCst) {
            return Err(CoreError::process(
                "SW_PREP_FAIL",
                "injected prepare failure",
            ));
        }
        self.inner.prepare_attempt(a)
    }
    fn start_attempt(&self, a: &LaunchAttempt) -> sw_machined_core::error::CoreResult<()> {
        if self.fail_start.swap(false, Ordering::SeqCst) {
            return Err(CoreError::process(
                "SW_START_FAIL",
                "injected start failure",
            ));
        }
        self.inner.start_attempt(a)
    }
    fn request_guest_shutdown(&self, a: &LaunchAttempt) -> sw_machined_core::error::CoreResult<()> {
        self.inner.request_guest_shutdown(a)
    }
    fn stop_attempt(
        &self,
        a: &LaunchAttempt,
        force: bool,
    ) -> sw_machined_core::error::CoreResult<()> {
        if self.keep_active.load(Ordering::SeqCst) {
            return Ok(());
        }
        self.inner.stop_attempt(a, force)
    }
    fn observe_attempt(
        &self,
        a: &LaunchAttempt,
    ) -> sw_machined_core::error::CoreResult<LaunchProcess> {
        if self.fail_observe.load(Ordering::SeqCst) {
            return Err(CoreError::process(
                "SW_OBS_FAIL",
                "injected observe failure",
            ));
        }
        self.inner.observe_attempt(a)
    }
    fn read_boot_log(
        &self,
        a: &LaunchAttempt,
    ) -> sw_machined_core::error::CoreResult<sw_machined_core::wire::BootLogRecord> {
        self.inner.read_boot_log(a)
    }
    fn read_exit_status(
        &self,
        a: &LaunchAttempt,
    ) -> sw_machined_core::error::CoreResult<sw_machined_core::wire::ExitStatusRecord> {
        self.inner.read_exit_status(a)
    }
    fn cleanup_attempt(&self, a: &LaunchAttempt) -> sw_machined_core::error::CoreResult<()> {
        self.inner.cleanup_attempt(a)
    }
}

async fn create_stopped_vm(h: &TestHarness, name: &str) -> Result<String> {
    let def_req = DefineMachineRequest {
        request_id: random_hex_id(),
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
    };
    let resp = raw_http(
        &h.socket,
        "POST",
        "/v1/machines",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&def_req)?),
    )
    .await?;
    assert_eq!(resp.status, 200);
    let mid = serde_json::from_slice::<serde_json::Value>(&resp.body)?["machine"]["id"]
        .as_str()
        .expect("machine id string")
        .to_owned();
    Ok(mid)
}

#[tokio::test]
async fn failed_prepare_start_stop_and_reconcile() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("swr-")
        .tempdir_in("/tmp")
        .or_else(|_| TempDir::new())?;
    let state_dir = tmp.path().join("state");
    std::fs::create_dir(&state_dir)?;
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
    let sock_dir = tmp.path().join("run");
    std::fs::create_dir(&sock_dir)?;
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o750))?;
    let sock = sock_dir.join("api.sock");
    let clock: Arc<dyn sw_compute::Clock> = Arc::new(sw_compute::SystemClock);
    let store = Arc::new(RegistryStore::open(&state_dir, Arc::clone(&clock))?);
    let flaky = Arc::new(FlakyLaunchDriver::new());
    let mut drivers = HostDrivers::fake();
    drivers.launcher = Arc::clone(&flaky) as Arc<dyn LaunchDriver>;
    let drivers = Arc::new(drivers);
    let gid = std::fs::metadata(&sock_dir)?.gid();
    let server = RuntimeServer::start(Arc::clone(&store), Arc::clone(&drivers), sock.clone(), gid)?;

    let img_sha = sha256_hex(b"img");
    let krn_sha = sha256_hex(b"krn");
    let vmm_sha = sha256_hex(b"vmm");
    for (kind, sha, user, krel, rver) in [
        ("image", &img_sha, Some("forge"), None, None),
        ("kernel", &krn_sha, None, Some("6.12"), None),
        ("vmm", &vmm_sha, None, None, Some("1.9")),
    ] {
        let desc = ArtifactDescription {
            kind: kind.to_owned(),
            manifest_sha256: sha.clone(),
            architecture: std::env::consts::ARCH.to_owned(),
            guest_user: user.map(str::to_owned),
            kernel_release: krel.map(str::to_owned),
            runtime_version: rver.map(str::to_owned),
            files: Vec::new(),
        };
        let r = raw_http(
            &sock,
            "POST",
            &format!("/v1/artifacts/{kind}/{sha}"),
            &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
            Some(&serde_json::to_vec(&desc)?),
        )
        .await?;
        assert_eq!(r.status, 200);
    }

    let def = DefineMachineRequest {
        request_id: random_hex_id(),
        spec: MachineSpec {
            name: "flaky-vm".to_owned(),
            cpus: 1,
            memory_mib: 512,
            disk_gib: 8,
            image_sha256: img_sha,
            kernel_sha256: krn_sha,
            vmm_sha256: vmm_sha,
            ..MachineSpec::default()
        },
    };
    let cr = raw_http(
        &sock,
        "POST",
        "/v1/machines",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&def)?),
    )
    .await?;
    let mid = serde_json::from_slice::<serde_json::Value>(&cr.body)?["machine"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Inject prepare failure -> attempt marked failed, one_active_launch freed.
    flaky.fail_prepare.store(true, Ordering::SeqCst);
    let r1 = raw_http(
        &sock,
        "POST",
        &format!("/v1/machines/{mid}/start"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(
            &serde_json::json!({"request_id": random_hex_id()}),
        )?),
    )
    .await?;
    assert_ne!(r1.status, 200);
    assert_eq!(
        store.latest_launch_for_machine(&mid)?.unwrap().stage,
        "failed"
    );

    // Inject start failure -> attempt marked failed, one_active_launch freed.
    flaky.fail_start.store(true, Ordering::SeqCst);
    let r2 = raw_http(
        &sock,
        "POST",
        &format!("/v1/machines/{mid}/start"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(
            &serde_json::json!({"request_id": random_hex_id()}),
        )?),
    )
    .await?;
    assert_ne!(r2.status, 200);
    assert_eq!(
        store.latest_launch_for_machine(&mid)?.unwrap().stage,
        "failed"
    );

    // Subsequent start succeeds cleanly!
    let r3 = raw_http(
        &sock,
        "POST",
        &format!("/v1/machines/{mid}/start"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(
            &serde_json::json!({"request_id": random_hex_id()}),
        )?),
    )
    .await?;
    assert_eq!(r3.status, 200);
    let launch_id = serde_json::from_slice::<serde_json::Value>(&r3.body)?["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Stop fails when observe returns Err without marking stopped.
    flaky.keep_active.store(true, Ordering::SeqCst);
    flaky.fail_observe.store(true, Ordering::SeqCst);
    let stop_err = raw_http(
        &sock,
        "POST",
        &format!("/v1/machines/{mid}/stop"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(br#"{"force":false}"#),
    )
    .await?;
    assert_ne!(stop_err.status, 200);
    assert_eq!(
        store.get_launch_attempt(&launch_id)?.unwrap().stage,
        "running"
    );

    // Stop refuses when process remains active.
    flaky.fail_observe.store(false, Ordering::SeqCst);
    let stop_active = raw_http(
        &sock,
        "POST",
        &format!("/v1/machines/{mid}/stop"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(br#"{"force":false}"#),
    )
    .await?;
    assert_eq!(stop_active.status, 409);
    assert_eq!(
        store.get_launch_attempt(&launch_id)?.unwrap().stage,
        "running"
    );

    // Reconcile leaves running attempt alone when observe returns Err.
    flaky.fail_observe.store(true, Ordering::SeqCst);
    server.state.reconcile_launches()?;
    assert_eq!(
        store.get_launch_attempt(&launch_id)?.unwrap().stage,
        "running"
    );

    // Normal stop succeeds.
    flaky.fail_observe.store(false, Ordering::SeqCst);
    flaky.keep_active.store(false, Ordering::SeqCst);
    let stop_ok = raw_http(
        &sock,
        "POST",
        &format!("/v1/machines/{mid}/stop"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(br#"{"force":false}"#),
    )
    .await?;
    assert_eq!(stop_ok.status, 200);
    assert_eq!(
        store.get_launch_attempt(&launch_id)?.unwrap().stage,
        "stopped"
    );

    server.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn suspend_resume_and_root_restore_distinct_preservation() -> Result<()> {
    let h = TestHarness::start()?;
    h.seed_artifacts().await?;
    let rt = h.runtime_client();
    let mid = create_stopped_vm(&h, "susp-vm").await?;

    // Start, suspend, resume.
    let _ = rt.start(&mid, &random_hex_id()).await?;
    let susp_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/machines/{mid}/suspend"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(
            &serde_json::json!({"request_id": random_hex_id()}),
        )?),
    )
    .await?;
    assert_eq!(
        susp_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&susp_resp.body)
    );
    let susp: serde_json::Value = serde_json::from_slice(&susp_resp.body)?;
    assert_eq!(susp["stage"], "ready");
    let susp_id = susp["id"].as_str().unwrap();
    assert!(h.store.get_saved_generation(susp_id)?.is_some());

    let res_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/machines/{mid}/resume"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(
            &serde_json::json!({"request_id": random_hex_id()}),
        )?),
    )
    .await?;
    assert_eq!(
        res_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&res_resp.body)
    );
    let resume: serde_json::Value = serde_json::from_slice(&res_resp.body)?;
    assert_eq!(resume["stage"], "ready");
    assert!(resume["clock"].is_object());
    assert!(h.store.get_resume_authority(susp_id)?.is_some());

    // Stop, checkpoint, and root-restore with distinct preservation checkpoint ID.
    let _ = rt.stop(&mid, false).await?;
    let cp_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/machines/{mid}/root-checkpoints"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(
            &serde_json::json!({"request_id": random_hex_id()}),
        )?),
    )
    .await?;
    assert_eq!(cp_resp.status, 200);
    let cp_id = serde_json::from_slice::<serde_json::Value>(&cp_resp.body)?["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let rr_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/machines/{mid}/root-restores"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&serde_json::json!({
            "request_id": random_hex_id(),
            "checkpoint_id": cp_id,
        }))?),
    )
    .await?;
    assert_eq!(
        rr_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&rr_resp.body)
    );
    let rr: serde_json::Value = serde_json::from_slice(&rr_resp.body)?;
    assert_eq!(rr["stage"], "ready");
    assert_ne!(rr["preservation_checkpoint_id"].as_str().unwrap(), cp_id);

    h.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn capture_superseded_and_replay_mismatch() -> Result<()> {
    let h = TestHarness::start()?;
    h.seed_artifacts().await?;
    let rt = h.runtime_client();
    let mid = create_stopped_vm(&h, "cap-vm").await?;

    let cap1_req = random_hex_id();
    let cap1 = rt
        .capture(
            &mid,
            &CaptureRequest {
                request_id: cap1_req.clone(),
                name: "c1".to_owned(),
            },
        )
        .await?;
    let _cap2 = rt
        .capture(
            &mid,
            &CaptureRequest {
                request_id: random_hex_id(),
                name: "c2".to_owned(),
            },
        )
        .await?;

    // Capture replay mismatch -> 409 request-mismatch.
    let cap_mis = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/machines/{mid}/captures"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&serde_json::json!({
            "request_id": cap1_req,
            "name": "different-name",
        }))?),
    )
    .await?;
    assert_eq!(cap_mis.status, 409);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&cap_mis.body)?["code"],
        "request-mismatch"
    );

    // Restoring superseded cap1 -> 409 capture-superseded.
    let sup = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/captures/{}/restores", cap1.id),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&RestoreRequest {
            request_id: random_hex_id(),
            machine_id: mid.clone(),
        })?),
    )
    .await?;
    assert_eq!(sup.status, 409);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&sup.body)?["code"],
        "capture-superseded"
    );

    // Clone replay mismatch -> 409 request-mismatch.
    let gen_id = cap1.generation_id.unwrap();
    let clone_req_id = random_hex_id();
    let _ = rt
        .clone_generation(&CloneRequest {
            request_id: clone_req_id.clone(),
            generation_id: gen_id.clone(),
            name: "clone-a".to_owned(),
            cpus: 2,
            memory_mib: 512,
        })
        .await?;
    let clone_mis = raw_http(
        &h.socket,
        "POST",
        "/v1/generation-clones",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&serde_json::json!({
            "request_id": clone_req_id,
            "generation_id": gen_id,
            "name": "clone-other",
            "cpus": 2,
            "memory_mib": 512,
        }))?),
    )
    .await?;
    assert_eq!(clone_mis.status, 409);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&clone_mis.body)?["code"],
        "request-mismatch"
    );

    h.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn builder_seal_capture_and_public_build_file_schema72() -> Result<()> {
    let h = TestHarness::start()?;
    h.seed_artifacts().await?;
    let rt = h.runtime_client();
    let mid = create_stopped_vm(&h, "bld-vm").await?;
    let launch = rt.start(&mid, &random_hex_id()).await?;

    let bs_resp = raw_http(
        &h.socket,
        "POST",
        "/v1/builder-storage",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&serde_json::json!({
            "request_id": random_hex_id(),
            "machine_id": mid,
        }))?),
    )
    .await?;
    assert_eq!(
        bs_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&bs_resp.body)
    );
    let bs: serde_json::Value = serde_json::from_slice(&bs_resp.body)?;
    let builder_id = bs["id"].as_str().unwrap();
    let layout_id = bs["layout"]["id"].as_str().unwrap();

    // Seal reservation -> prepare -> capture (exercises BOTH builder_capture_complete_* triggers!).
    let res_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/base-builders/{mid}/seal-reservations"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(
            &serde_json::json!({"request_id": random_hex_id()}),
        )?),
    )
    .await?;
    assert_eq!(res_resp.status, 200);
    let res_id = serde_json::from_slice::<serde_json::Value>(&res_resp.body)?["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let prep_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/builder-seal-reservations/{res_id}/prepare"),
        &[(PROTOCOL_HEADER, "1")],
        None,
    )
    .await?;
    assert_eq!(prep_resp.status, 200);

    let cap_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/builder-seal-reservations/{res_id}/capture"),
        &[(PROTOCOL_HEADER, "1")],
        None,
    )
    .await?;
    assert_eq!(
        cap_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&cap_resp.body)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&cap_resp.body)?["stage"],
        "captured"
    );

    // Public base build -> file upload with bound attempt_id + guest_boot_id + run + pin!
    let pb_resp = raw_http(
        &h.socket,
        "POST",
        "/v1/public-base-builds",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&serde_json::json!({
            "request_id": random_hex_id(),
            "builder_id": builder_id,
            "layout_id": layout_id,
            "inputs": {},
        }))?),
    )
    .await?;
    assert_eq!(
        pb_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&pb_resp.body)
    );
    let build_id = serde_json::from_slice::<serde_json::Value>(&pb_resp.body)?["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let boot_id = launch.process.guest_boot_id.as_deref().unwrap_or("boot-1");
    let file_resp = raw_http(
        &h.socket,
        "POST",
        &format!(
            "/v1/public-base-builds/{build_id}/files/0?attempt_id={}&guest_boot_id={boot_id}",
            launch.id
        ),
        &[
            (PROTOCOL_HEADER, "1"),
            ("Content-Type", "application/octet-stream"),
        ],
        Some(b"public-build-payload"),
    )
    .await?;
    assert_eq!(
        file_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&file_resp.body)
    );

    let run_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/public-base-builds/{build_id}/run"),
        &[(PROTOCOL_HEADER, "1")],
        None,
    )
    .await?;
    assert_eq!(run_resp.status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&run_resp.body)?["stage"],
        "building"
    );

    let pin_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/public-base-builds/{build_id}/pin"),
        &[(PROTOCOL_HEADER, "1")],
        None,
    )
    .await?;
    assert_eq!(pin_resp.status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&pin_resp.body)?["stage"],
        "ready"
    );

    h.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn tar_artifact_import_shutdown_drain_and_broken_symlink() -> Result<()> {
    let h = TestHarness::start()?;

    // Empty body refused.
    let empty = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/artifacts/kernel/{}", sha256_hex(b"empty")),
        &[(PROTOCOL_HEADER, "1")],
        None,
    )
    .await?;
    assert_eq!(empty.status, 400);

    // Build real tar.gz bundle with manifest.json + kernel blob.
    let kernel_bytes = b"fake-vmlinux-bytes";
    let kernel_sha = sha256_hex(kernel_bytes);
    let manifest = ArtifactDescription {
        kind: "kernel".to_owned(),
        manifest_sha256: String::new(),
        architecture: std::env::consts::ARCH.to_owned(),
        guest_user: None,
        kernel_release: Some("6.12".to_owned()),
        runtime_version: None,
        files: vec![ArtifactFileRecord {
            path: "vmlinux".to_owned(),
            sha256: kernel_sha,
            bytes: kernel_bytes.len() as i64,
        }],
    };
    let manifest_bytes_tmp = serde_json::to_vec(&manifest)?;
    // Use URL digest matching exact manifest.json SHA-256.
    // Note: in our verifier both sha256(manifest.json) and desc.manifest_sha256 must match URL digest.
    // Craft a raw tar header with path "../escape" to exercise the server's traversal guard.
    let mut raw_tar = vec![0u8; 512 + 512 + 1024];
    raw_tar[..9].copy_from_slice(b"../escape");
    raw_tar[100..107].copy_from_slice(b"0000644");
    let size_oct = format!("{:011o}", kernel_bytes.len());
    raw_tar[124..135].copy_from_slice(size_oct.as_bytes());
    raw_tar[148..156].copy_from_slice(b"        ");
    raw_tar[156] = b'0';
    raw_tar[257..263].copy_from_slice(b"ustar\0");
    raw_tar[263..265].copy_from_slice(b"00");
    let cksum: u32 = raw_tar[..512].iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{cksum:06o}\0 ");
    raw_tar[148..156].copy_from_slice(cksum_str.as_bytes());
    raw_tar[512..512 + kernel_bytes.len()].copy_from_slice(kernel_bytes);
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut enc, &raw_tar)?;
    let bad_tar = enc.finish()?;
    let bad_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/artifacts/kernel/{}", sha256_hex(&manifest_bytes_tmp)),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/gzip")],
        Some(&bad_tar),
    )
    .await?;
    assert_eq!(bad_resp.status, 400);

    // Valid tar.gz bundle unpacks real files to disk under state_dir/artifacts/kernel/<digest>/.
    let valid_manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "kind": "kernel",
        "architecture": std::env::consts::ARCH,
        "kernel_release": "6.12",
        "files": [{
            "path": "vmlinux",
            "sha256": sha256_hex(kernel_bytes),
            "bytes": kernel_bytes.len(),
        }],
    }))?;
    let valid_digest = sha256_hex(&valid_manifest_bytes);
    let mut good_enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = Builder::new(&mut good_enc);
        let mut mhdr = Header::new_gnu();
        mhdr.set_size(valid_manifest_bytes.len() as u64);
        mhdr.set_mode(0o644);
        mhdr.set_cksum();
        tar.append_data(&mut mhdr, "manifest.json", &valid_manifest_bytes[..])?;
        let mut khdr = Header::new_gnu();
        khdr.set_size(kernel_bytes.len() as u64);
        khdr.set_mode(0o644);
        khdr.set_cksum();
        tar.append_data(&mut khdr, "vmlinux", &kernel_bytes[..])?;
        tar.finish()?;
    }
    let good_tar = good_enc.finish()?;
    let good_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/artifacts/kernel/{valid_digest}"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/gzip")],
        Some(&good_tar),
    )
    .await?;
    assert_eq!(
        good_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&good_resp.body)
    );
    let unpacked_kernel = h
        .state_dir
        .join("artifacts")
        .join("kernel")
        .join(&valid_digest)
        .join("vmlinux");
    assert_eq!(std::fs::read(&unpacked_kernel)?, kernel_bytes);

    // Startup recovery marks 'verified' imports missing files on disk as 'failed'.
    let missing_desc = ArtifactDescription {
        kind: "kernel".to_owned(),
        manifest_sha256: sha256_hex(b"missing-on-disk"),
        architecture: std::env::consts::ARCH.to_owned(),
        guest_user: None,
        kernel_release: Some("6.12".to_owned()),
        runtime_version: None,
        files: Vec::new(),
    };
    let imp =
        h.store
            .begin_artifact_import(None, &missing_desc, rustix::process::geteuid().as_raw())?;
    let _ = h.store.advance_artifact_import(&imp.id, "verified")?;
    h.server.as_ref().unwrap().state.recover_on_startup()?;
    let recovered = h.store.get_artifact_import(&imp.id)?.unwrap();
    assert_eq!(recovered.stage, "failed");
    assert_eq!(
        recovered.error_code.as_deref(),
        Some("artifact-files-missing")
    );
    drop(manifest);

    // Broken symlink at socket parent directory cleanly returns 403 socket-dir-invalid.
    let broken = h._tmp.path().join("broken-link");
    std::os::unix::fs::symlink(h._tmp.path().join("nonexistent-target"), &broken)?;
    let err = listen_runtime(
        &broken.join("api.sock"),
        rustix::process::getegid().as_raw(),
    )
    .expect_err("broken symlink parent must be rejected");
    assert_eq!(err.body.code, "socket-dir-invalid");

    // Verify streaming response holds in_flight > 0 until stream completes!
    h.seed_artifacts().await?;
    let mid = create_stopped_vm(&h, "drain-vm").await?;
    let launch = h.runtime_client().start(&mid, &random_hex_id()).await?;
    let vsock_base = h
        .store
        .get_launch_attempt(&launch.id)?
        .unwrap()
        .plan
        .unwrap()
        .vsock_socket
        .unwrap();
    std::fs::create_dir_all(std::path::Path::new(&vsock_base).parent().unwrap())?;
    let listener = UnixListener::bind(&vsock_base)?;
    let release = Arc::new(tokio::sync::Notify::new());
    let release_clone = Arc::clone(&release);
    let mut set = tokio::task::JoinSet::new();
    set.spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut b = [0u8; 1];
            let mut line = Vec::new();
            while s.read(&mut b).await.unwrap_or(0) == 1 {
                line.push(b[0]);
                if b[0] == b'\n' {
                    break;
                }
            }
            assert_eq!(line, format!("CONNECT {CONTROL_PORT}\n").as_bytes());
            let _ = s.write_all(b"OK 10001\nhello").await;
            let _ = s.flush().await;
            release_clone.notified().await;
            let _ = s.write_all(b"-world").await;
            let _ = s.shutdown().await;
        }
    });

    let sock_clone = h.socket.clone();
    let mut client = tokio::net::UnixStream::connect(&sock_clone).await?;
    let req = format!(
        "POST /v1/machines/{mid}/guest-control HTTP/1.1\r\nHost: sw\r\n{PROTOCOL_HEADER}: 1\r\nContent-Type: {GUEST_STREAM_CONTENT_TYPE}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await?;
    client.flush().await?;
    let mut head_buf = vec![0u8; 64];
    let n = client.read(&mut head_buf).await?;
    assert!(n > 0);
    let state_ref = h.server.as_ref().unwrap().state.clone();
    assert!(state_ref.in_flight.load(Ordering::Acquire) >= 1);
    release.notify_one();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await?;
    let _ = set.join_next().await;

    h.shutdown().await?;
    Ok(())
}
