//! End-to-end integration tests invoking the compiled `sw-machined` binary against
//! itself and a live in-process `RuntimeServer`.
#![allow(
    clippy::disallowed_methods,
    reason = "integration tests spawn the compiled binary and create temp fixtures"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;
use std::sync::Arc;

use sw_compute::{Clock, SystemClock};
use sw_machined_core::fs::sha256_hex;
use sw_machined_drivers::HostDrivers;
use sw_machined_server::RuntimeServer;
use sw_machined_store::RegistryStore;
use tempfile::TempDir;

const EMBEDDED_INSTALLER: &[u8] =
    include_bytes!("../../../../clients/cli/pkg/assets/host/install-runtime-linux.sh");
const EMBEDDED_PREREQS: &[u8] =
    include_bytes!("../../../../clients/cli/pkg/assets/host/prerequisites-linux.sh");

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sw-machined")
}

fn current_platform() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-amd64",
        ("linux", "aarch64") => "linux-arm64",
        ("macos", "x86_64") => "darwin-amd64",
        ("macos", "aarch64") => "darwin-arm64",
        other => panic!("unsupported test host platform: {other:?}"),
    }
}

#[allow(clippy::unwrap_used)]
fn start_test_server(
    rt: &tokio::runtime::Runtime,
) -> (
    TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    Arc<RegistryStore>,
    RuntimeServer,
) {
    let tmp = tempfile::Builder::new()
        .prefix("swm-")
        .tempdir_in("/tmp")
        .unwrap_or_else(|_| TempDir::new().unwrap());
    let state_dir = tmp.path().join("state");
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock_dir = tmp.path().join("run");
    std::fs::create_dir(&sock_dir).unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    let socket = sock_dir.join("api.sock");
    use std::os::unix::fs::MetadataExt as _;
    let gid = std::fs::metadata(&sock_dir).unwrap().gid();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let store = Arc::new(RegistryStore::open(&state_dir, clock).unwrap());
    let drivers = Arc::new(HostDrivers::fake());
    let server = rt.block_on(async {
        RuntimeServer::start(Arc::clone(&store), drivers, socket.clone(), gid).unwrap()
    });
    (tmp, state_dir, socket, store, server)
}

#[allow(clippy::unwrap_used)]
fn spawn_mock_vsock_server(
    vsock_path: std::path::PathBuf,
    accept_count: usize,
) -> std::thread::JoinHandle<()> {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use sw_guest_protocol::frame::{self, EXIT, INPUT_END, OUTPUT, READY, REQUEST};
    use sw_guest_protocol::request::{Decoded, decode_request};

    if let Some(parent) = vsock_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let listener = UnixListener::bind(&vsock_path).unwrap();
    std::thread::spawn(move || {
        for _ in 0..accept_count {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while stream.read(&mut b).unwrap() == 1 {
                line.push(b[0]);
                if b[0] == b'\n' {
                    break;
                }
            }
            assert_eq!(line, b"CONNECT 1024\n");
            stream.write_all(b"OK 10000\n").unwrap();
            stream.flush().unwrap();

            let (kind, payload) = frame::read_frame(&mut stream).unwrap();
            assert_eq!(kind, REQUEST);
            let Decoded::Request(req) = decode_request(&payload) else {
                panic!("invalid mock guest request");
            };
            let ready = serde_json::to_vec(&serde_json::json!({
                "protocol": 1,
                "boot_id": "boot-test-1",
                "version": "mock-1",
                "capabilities": ["process-dumps-disabled-v1"],
            }))
            .unwrap();
            frame::write_frame(&mut stream, READY, &ready).unwrap();
            stream.flush().unwrap();
            if req.method == "ping" {
                continue;
            }
            loop {
                if frame::read_frame(&mut stream).unwrap().0 == INPUT_END {
                    break;
                }
            }
            let (out, code): (Vec<u8>, i32) = match req.argv.first().map(String::as_str) {
                Some("/bin/echo") => (format!("{}\n", req.argv[1..].join(" ")).into_bytes(), 0),
                Some("/bin/fail") => (b"boom\n".to_vec(), 42),
                _ => (Vec::new(), 0),
            };
            if !out.is_empty() {
                frame::write_frame(&mut stream, OUTPUT, &out).unwrap();
            }
            frame::write_frame(&mut stream, EXIT, code.to_string().as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    })
}

#[allow(clippy::unwrap_used)]
fn run_ok_json(args: &[&str]) -> serde_json::Value {
    let out = Command::new(bin()).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "args {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn version_and_release_info_match_contract() {
    let ver = run_ok_json(&["version", "--output", "json"]);
    assert_eq!(ver["product"], "somewhere");
    assert_eq!(ver["command"], "somewhere");

    let rel = run_ok_json(&["host", "runtime", "release-info", "--output", "json"]);
    assert_eq!(rel["runtime"]["protocol"], 1);
    assert_eq!(rel["runtime"]["registry_schema"], 72);
    assert_eq!(rel["runtime"]["capabilities"].as_array().unwrap().len(), 75);
    assert_eq!(rel["installer_sha256"], sha256_hex(EMBEDDED_INSTALLER));
    assert_eq!(rel["prerequisites_sha256"], sha256_hex(EMBEDDED_PREREQS));
}

#[test]
fn verify_release_binary_on_self() {
    let ok = Command::new(bin())
        .args([
            "internal",
            "verify-release-binary",
            bin(),
            "--platform",
            current_platform(),
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let wrong = if current_platform() == "linux-amd64" {
        "linux-arm64"
    } else {
        "linux-amd64"
    };
    let bad = Command::new(bin())
        .args([
            "internal",
            "verify-release-binary",
            bin(),
            "--platform",
            wrong,
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
}

#[test]
fn internal_machined_refuses_non_root() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let out = Command::new(bin())
        .args(["internal", "machined"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Linux system service"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn live_runtime_server_status_observations_and_machines() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (_tmp, _state_dir, socket, _store, server) = start_test_server(&rt);
    let sock = socket.to_str().unwrap();

    let status = run_ok_json(&[
        "host", "runtime", "status", "--socket", sock, "--output", "json",
    ]);
    assert_eq!(status["protocol"], 1);
    assert_eq!(status["registry_schema"], 72);
    assert_eq!(status["capabilities"].as_array().unwrap().len(), 75);
    assert!(status["registry_id"].is_string());

    let obs = run_ok_json(&[
        "host",
        "runtime",
        "observations",
        "--socket",
        sock,
        "--output",
        "json",
    ]);
    assert!(obs["machines"].is_array());

    let mach = run_ok_json(&[
        "host", "runtime", "machines", "--socket", sock, "--output", "json",
    ]);
    assert!(mach.is_array());

    rt.block_on(server.shutdown()).unwrap();
}

#[test]
fn tracing_stderr_does_not_deadlock_concurrent_runtime_requests() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .with_max_level(tracing_subscriber::filter::LevelFilter::INFO)
        .try_init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let (_tmp, _state_dir, socket, _store, server) = start_test_server(&rt);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let sock = socket.clone();
        handles.push(std::thread::spawn(move || {
            let client = sw_machined_core::client::Client::new(sock)
                .with_timeout(std::time::Duration::from_secs(5));
            let status = client
                .status()
                .expect("concurrent status request timed out or failed");
            assert_eq!(status.protocol, 1);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    rt.block_on(server.shutdown()).unwrap();
}

#[test]
fn import_image_streams_tar_gz_and_persists_artifact() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (tmp, state_dir, socket, store, server) = start_test_server(&rt);

    let bundle_dir = tmp.path().join("img-bundle");
    std::fs::create_dir(&bundle_dir).unwrap();
    std::fs::set_permissions(&bundle_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let rootfs_bytes = b"mock-ext4-rootfs-payload";
    std::fs::write(bundle_dir.join("rootfs.ext4"), rootfs_bytes).unwrap();
    std::fs::set_permissions(
        bundle_dir.join("rootfs.ext4"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schema": 1,
        "kind": "image",
        "os": "linux",
        "architecture": std::env::consts::ARCH,
        "guest_user": "forge",
        "guest_uid": 1000,
        "guest_protocol": 1,
        "root_device": "/dev/vda",
        "filesystem_uuid": "11111111-1111-1111-1111-111111111111",
        "files": {
            "rootfs": {
                "path": "rootfs.ext4",
                "sha256": sha256_hex(rootfs_bytes),
                "bytes": rootfs_bytes.len(),
            }
        }
    }))
    .unwrap();
    let digest = sha256_hex(&manifest_bytes);
    std::fs::write(bundle_dir.join("image.json"), &manifest_bytes).unwrap();
    std::fs::set_permissions(
        bundle_dir.join("image.json"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    let sock = socket.to_str().unwrap();
    let bdir = bundle_dir.to_str().unwrap();
    let receipt = run_ok_json(&[
        "host",
        "runtime",
        "import-image",
        "--socket",
        sock,
        "--digest",
        &digest,
        bdir,
        "--output",
        "json",
    ]);
    assert_eq!(receipt["already_present"], false);
    assert_eq!(receipt["artifact"]["description"]["kind"], "image");
    assert_eq!(
        receipt["artifact"]["description"]["manifest_sha256"],
        digest
    );

    let art_dir = state_dir.join("artifacts").join("image").join(&digest);
    assert_eq!(
        std::fs::read(art_dir.join("rootfs.ext4")).unwrap(),
        rootfs_bytes
    );
    assert_eq!(
        sha256_hex(&std::fs::read(art_dir.join("manifest.json")).unwrap()),
        digest
    );
    assert!(store.get_artifact("image", &digest).unwrap().is_some());

    let replay = run_ok_json(&[
        "host",
        "runtime",
        "import-image",
        "--socket",
        sock,
        "--digest",
        &digest,
        bdir,
        "--output",
        "json",
    ]);
    assert_eq!(replay["already_present"], true);

    rt.block_on(server.shutdown()).unwrap();
}

#[test]
fn guest_exec_direct_vsock_and_via_daemon_stream() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (tmp, _state_dir, socket, store, server) = start_test_server(&rt);

    // Direct Firecracker vsock ping + exec via `internal guest-exec`.
    let direct_vsock = tmp.path().join("direct.vsock");
    let direct_srv = spawn_mock_vsock_server(direct_vsock.clone(), 2);
    let dvs = direct_vsock.to_str().unwrap();

    let pv = run_ok_json(&[
        "internal",
        "guest-exec",
        "--vsock",
        dvs,
        "--ping",
        "--output",
        "json",
    ]);
    assert_eq!(pv["protocol"], 1);
    assert_eq!(pv["guest_boot_id"], "boot-test-1");
    assert_eq!(pv["version"], "mock-1");

    let exec_direct = Command::new(bin())
        .args([
            "internal",
            "guest-exec",
            "--vsock",
            dvs,
            "--",
            "/bin/echo",
            "hello-vsock",
        ])
        .output()
        .unwrap();
    assert!(
        exec_direct.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&exec_direct.stderr)
    );
    assert_eq!(exec_direct.stdout, b"hello-vsock\n");
    direct_srv.join().unwrap();

    // Daemon chunked duplex ping + exec + non-zero exit via `host runtime guest-exec`.
    let client = sw_machined_core::client::Client::new(&socket);
    let image_sha = sha256_hex(b"img");
    let kernel_sha = sha256_hex(b"kern");
    let vmm_sha = sha256_hex(b"vmm");
    for (kind, sha, user, krel, rver) in [
        ("image", &image_sha, Some("forge"), None, None),
        ("kernel", &kernel_sha, None, Some("6.12"), None),
        ("vmm", &vmm_sha, None, None, Some("1.9")),
    ] {
        let _: serde_json::Value = client
            .post_json(
                &format!("/v1/artifacts/{kind}/{sha}"),
                &serde_json::json!({
                    "kind": kind,
                    "manifest_sha256": sha,
                    "architecture": std::env::consts::ARCH,
                    "guest_user": user,
                    "kernel_release": krel,
                    "runtime_version": rver,
                    "files": [],
                }),
            )
            .unwrap();
    }
    let defined: serde_json::Value = client
        .post_json(
            "/v1/machines",
            &serde_json::json!({
                "request_id": "11111111111111111111111111111111",
                "spec": {
                    "name": "cli-guest-vm",
                    "cpus": 2,
                    "memory_mib": 512,
                    "disk_gib": 8,
                    "image_sha256": image_sha,
                    "kernel_sha256": kernel_sha,
                    "vmm_sha256": vmm_sha,
                }
            }),
        )
        .unwrap();
    let mid = defined["machine"]["id"].as_str().unwrap().to_owned();
    let started: serde_json::Value = client
        .post_json(
            &format!("/v1/machines/{mid}/start"),
            &serde_json::json!({ "request_id": "22222222222222222222222222222222" }),
        )
        .unwrap();
    let vsock_base = store
        .get_launch_attempt(started["id"].as_str().unwrap())
        .unwrap()
        .unwrap()
        .plan
        .unwrap()
        .vsock_socket
        .unwrap();
    let daemon_srv = spawn_mock_vsock_server(std::path::PathBuf::from(&vsock_base), 3);
    let sock = socket.to_str().unwrap();

    let dv = run_ok_json(&[
        "host",
        "runtime",
        "guest-exec",
        &mid,
        "--socket",
        sock,
        "--ping",
        "--output",
        "json",
    ]);
    assert_eq!(dv["protocol"], 1);
    assert_eq!(dv["guest_boot_id"], "boot-test-1");
    assert_eq!(dv["version"], "mock-1");

    let exec_daemon = Command::new(bin())
        .args([
            "host",
            "runtime",
            "guest-exec",
            &mid,
            "--socket",
            sock,
            "--",
            "/bin/echo",
            "hello-daemon",
        ])
        .output()
        .unwrap();
    assert!(
        exec_daemon.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&exec_daemon.stderr)
    );
    assert_eq!(exec_daemon.stdout, b"hello-daemon\n");

    let fail_daemon = Command::new(bin())
        .args([
            "host",
            "runtime",
            "guest-exec",
            &mid,
            "--socket",
            sock,
            "--",
            "/bin/fail",
        ])
        .output()
        .unwrap();
    assert!(!fail_daemon.status.success());
    daemon_srv.join().unwrap();

    rt.block_on(server.shutdown()).unwrap();
}
