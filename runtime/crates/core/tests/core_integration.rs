//! Comprehensive unit & integration tests for `sw-machined-core`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests use host temp files, subprocesses, and Unix listeners directly"
)]

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use sw_machined_core::client::Client;
use sw_machined_core::error::{ApiError, CoreError, RuntimeError, parse_runtime_error};
use sw_machined_core::fs::{self, strictfile};
use sw_machined_core::host::{
    backend, build, gateway, image, instance_env, onboarding, prereq, repo, sealing, vmm,
};
use sw_machined_core::process::{CommandOutput, CommandRunner, CommandSpec, ExecRunner};
use sw_machined_core::protocol::{
    DEFAULT_SOCKET, DEFAULT_STATE_DIR, MAX_MESSAGE_SIZE, PROTOCOL_HEADER, PROTOCOL_VERSION,
    REGISTRY_SCHEMA, RELEASE_CAPABILITIES, release_status,
};
use sw_machined_core::security::{agentauth, credentials, temporaryaccess};
use sw_machined_core::wire;

#[test]
fn protocol_matches_go_release_status() {
    let status = release_status();
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(REGISTRY_SCHEMA, 72);
    assert_eq!(DEFAULT_SOCKET, "/run/sw-machined/api.sock");
    assert_eq!(DEFAULT_STATE_DIR, "/var/lib/sw-machined");
    assert_eq!(PROTOCOL_HEADER, "X-Sw-Runtime-Protocol");
    assert_eq!(MAX_MESSAGE_SIZE, 8 << 20);
    assert_eq!(status.protocol, 1);
    assert_eq!(status.registry_schema, 72);
    assert_eq!(status.registry_id, None);
    assert_eq!(status.capabilities.len(), 75);
    assert_eq!(RELEASE_CAPABILITIES.len(), 75);
    assert_eq!(status.capabilities[0], "artifact-store");
    assert_eq!(status.capabilities[30], "base-data-writer-fence");
    assert_eq!(status.capabilities[74], "broker-channels");
    let unique: BTreeSet<&str> = RELEASE_CAPABILITIES.iter().copied().collect();
    assert_eq!(unique.len(), 75, "capabilities must be unique");
    assert!(status.has_capability("machine-captures"));
    assert_eq!(
        status.missing_capabilities(&["artifact-store", "no-such-cap"]),
        vec!["no-such-cap"]
    );
}

#[test]
fn runtime_error_format_and_parse_roundtrip() {
    let err = RuntimeError {
        status: 409,
        code: "clone-conflict".to_owned(),
        message: "already exists".to_owned(),
        step: "root-volume".to_owned(),
        detail: "pool busy".to_owned(),
    };
    let rendered = err.to_string();
    assert_eq!(
        rendered,
        "host runtime clone-conflict: already exists\nstep: root-volume\ndetail: pool busy"
    );
    let parsed = parse_runtime_error(&format!("prefix noise\n{rendered}\ntrailing")).unwrap();
    assert_eq!(parsed.code, "clone-conflict");
    assert_eq!(parsed.message, "already exists");
    assert_eq!(parsed.failed_step(), ("root-volume", "pool busy"));

    // Invalid lines must not match.
    assert!(parse_runtime_error("host runtime bad code: msg").is_none());
    assert!(parse_runtime_error("host runtime : msg").is_none());
    assert!(parse_runtime_error("unrelated output").is_none());

    let api = ApiError::new("denied", "nope").with_step("auth", "missing group");
    let rt = api.into_runtime_error(403);
    assert_eq!(rt.status, 403);
    assert_eq!(rt.step, "auth");
    assert_eq!(rt.detail, "missing group");
}

#[test]
fn unix_http_client_status_chunked_error_and_trace() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("api.sock");
    let listener = UnixListener::bind(&sock).unwrap();

    let traces = Arc::new(Mutex::new(Vec::new()));
    let traces_hook = Arc::clone(&traces);
    let server = std::thread::spawn(move || {
        for expected in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let mut headers = Vec::new();
            let mut content_len = 0usize;
            reader.read_line(&mut line).unwrap();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                let t = h.trim_end();
                if t.is_empty() {
                    break;
                }
                if let Some(v) = t.strip_prefix("Content-Length: ") {
                    content_len = v.parse().unwrap();
                }
                headers.push(t.to_owned());
            }
            assert!(headers.iter().any(|h| h == "X-Sw-Runtime-Protocol: 1"));
            assert!(headers.iter().any(|h| h == "Host: sw-machined"));
            if content_len > 0 {
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
            }

            let resp = match expected {
                0 => {
                    let json = serde_json::to_string(&release_status()).unwrap();
                    format!(
                        "HTTP/1.1 200 OK\r\nX-Sw-Runtime-Protocol: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json}",
                        json.len()
                    )
                }
                1 => {
                    // Chunked response
                    let part1 = r#"{"publication":"#;
                    let part2 = r#"{"id":"abc"}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nX-Sw-Runtime-Protocol: 1\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{part1}\r\n{:x}\r\n{part2}\r\n0\r\n\r\n",
                        part1.len(),
                        part2.len()
                    )
                }
                2 => {
                    let err_json = r#"{"code":"bad-request","message":"missing id","step":"validate","detail":"empty"}"#;
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nX-Sw-Runtime-Protocol: 1\r\nContent-Length: {}\r\n\r\n{err_json}",
                        err_json.len()
                    )
                }
                _ => {
                    // Wrong protocol header
                    "HTTP/1.1 200 OK\r\nX-Sw-Runtime-Protocol: 99\r\nContent-Length: 2\r\n\r\n{}"
                        .to_owned()
                }
            };
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    let mut client = Client::new(&sock);
    client.set_trace(Arc::new(move |t| {
        traces_hook.lock().unwrap().push(t);
    }));

    let status = client.status().unwrap();
    assert_eq!(status.capabilities.len(), 75);

    let head: wire::ApplicationBaseHead = client.get_json("/v1/application-base").unwrap();
    assert_eq!(head.publication.unwrap().id, "abc");

    let err = client
        .post_json::<_, serde_json::Value>("/v1/fail", &serde_json::json!({"x": 1}))
        .unwrap_err();
    match err {
        CoreError::Runtime(rt) => {
            assert_eq!(rt.status, 400);
            assert_eq!(rt.code, "bad-request");
            assert_eq!(rt.failed_step(), ("validate", "empty"));
        }
        other => panic!("expected Runtime error, got {other:?}"),
    }

    let mismatch = client.status().unwrap_err();
    assert!(matches!(mismatch, CoreError::Protocol(_)));

    server.join().unwrap();
    assert_eq!(traces.lock().unwrap().len(), 4);
}

#[test]
fn strictfile_and_atomic_fs_helpers() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Group-writable root must be refused by write_strict_file.
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(strictfile::write_strict_file(root, "sub/data.txt", b"hello", 0o600, None).is_err());

    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    fs::ensure_dir(&root.join("sub"), 0o700).unwrap();
    fs::check_private_dir(&root.join("sub"), 0o700, None).unwrap();

    strictfile::write_strict_file(root, "sub/data.txt", b"hello", 0o600, None).unwrap();
    let got = strictfile::read_strict_file(root, "sub/data.txt", 1024, None).unwrap();
    assert_eq!(got, b"hello");

    // Path traversal and symlinks must be rejected.
    assert!(strictfile::read_strict_file(root, "../escape", 1024, None).is_err());
    assert!(strictfile::read_strict_file(root, "/etc/passwd", 1024, None).is_err());
    let link = root.join("sub/link.txt");
    symlink(root.join("sub/data.txt"), &link).unwrap();
    assert!(strictfile::read_strict_file(root, "sub/link.txt", 1024, None).is_err());
    assert!(fs::read_regular_bounded(&link, 1024).is_err());

    // Bounded read limit.
    assert!(strictfile::read_strict_file(root, "sub/data.txt", 3, None).is_err());

    // Random ID & SHA-256.
    let id = fs::random_hex_id();
    assert_eq!(id.len(), 32);
    assert!(
        id.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(
        fs::sha256_hex(b"hello"),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );

    // Lock file + flock.
    let lock_file = fs::open_lock_file(&root.join("state.lock"), 0o600, 0o700).unwrap();
    assert!(fs::flock_exclusive(&lock_file, true).unwrap());
    fs::flock_unlock(&lock_file).unwrap();

    // Free bytes.
    assert!(fs::free_bytes(root).unwrap() > 0);
}

#[test]
fn process_runner_captures_and_enforces_timeout_and_cancel() {
    let runner = ExecRunner;
    let out = runner
        .run(
            &CommandSpec::new("sh")
                .args(["-c", "cat"])
                .stdin(b"ping".to_vec()),
        )
        .unwrap();
    assert!(out.success);
    assert_eq!(out.stdout, b"ping");

    let err = runner
        .run(
            &CommandSpec::new("sleep")
                .arg("5")
                .timeout(Duration::from_millis(80)),
        )
        .unwrap_err();
    assert_eq!(err.code(), "SW_PROCESS_TIMEOUT");

    let cancel = Arc::new(AtomicBool::new(true));
    let cancelled = runner
        .run(&CommandSpec::new("sleep").arg("5").cancel(cancel))
        .unwrap_err();
    assert!(matches!(cancelled, CoreError::Cancelled(_)));
}

#[test]
fn security_credentials_temp_access_and_agentauth() {
    let store = credentials::SecretStore::parse_dotenv(
        "# comment\nexport GITHUB_TOKEN=\"ghp_secretvalue123\"\nGITLAB_ACCESS_TOKEN='glpat_xyz'\n",
    );
    assert_eq!(store.get("GITHUB_TOKEN"), Some("ghp_secretvalue123"));
    assert_eq!(store.get("GITLAB_ACCESS_TOKEN"), Some("glpat_xyz"));
    assert!(!format!("{store:?}").contains("ghp_secretvalue123"));
    assert_eq!(
        store.redact("header ghp_secretvalue123 tail"),
        "header [REDACTED] tail"
    );

    let t0: Timestamp = "2026-12-01T10:00:00Z".parse().unwrap();
    let t1: Timestamp = "2026-12-01T10:05:00Z".parse().unwrap();
    let t2: Timestamp = "2026-12-01T10:10:00Z".parse().unwrap();
    let lease =
        temporaryaccess::TemporaryAccessLease::new("lease-1", t0, t2, b"topsecret".to_vec())
            .unwrap();
    assert!(!format!("{lease:?}").contains("topsecret"));
    assert_eq!(lease.secret_at(t1).unwrap(), b"topsecret");
    assert!(lease.secret_at(t2).is_err());

    let agents = agentauth::agents().unwrap();
    assert!(agents.contains(&"codex".to_owned()));
    assert!(agents.contains(&"claude".to_owned()));
    assert!(agents.contains(&"omp".to_owned()));
    let paths = agentauth::paths_for_home("/home/dev").unwrap();
    assert!(paths.iter().any(|p| p.ends_with(".omp/agent/agent.db-wal")));
    assert!(!agentauth::CREDENTIALS_PY.is_empty());
    assert!(!agentauth::SEEDCHECK_PY.is_empty());
    assert!(agentauth::validate_selection(&["nonexistent".to_owned()]).is_err());
}

#[test]
fn host_vmm_catalog_and_image_modes() {
    let catalog = vmm::read_catalog().unwrap();
    assert_eq!(catalog.current, "1.17.0");
    let amd64 = vmm::current_release("amd64").unwrap();
    let manifest_bytes = amd64.manifest_bytes().unwrap();
    let parsed = vmm::parse_manifest(&manifest_bytes).unwrap();
    assert_eq!(parsed.version, "1.17.0");
    let sha = amd64.manifest_sha256().unwrap();
    assert_eq!(vmm::approved_manifest(&sha).unwrap().architecture, "amd64");

    let desc = image::Description {
        kind: image::ArtifactKind::Vmm,
        manifest_sha256: sha,
        architecture: "amd64".to_owned(),
        guest_user: None,
        kernel_release: None,
        runtime_version: Some("1.17.0".to_owned()),
        files: Vec::new(),
    };
    assert_eq!(image::stored_mode(&desc, "firecracker").unwrap(), 0o555);
    assert_eq!(image::stored_mode(&desc, "jailer").unwrap(), 0o555);
    assert_eq!(image::stored_mode(&desc, "LICENSE").unwrap(), 0o400);
    assert_eq!(image::stored_mode(&desc, "vmm.json").unwrap(), 0o400);
}

#[test]
fn host_prereq_sealing_instance_env_repo_build_gateway_backend() {
    assert!(prereq::is_ubuntu_2404("ID=ubuntu\nVERSION_ID=\"24.04\"\n"));
    assert!(!prereq::is_ubuntu_2404("ID=ubuntu\nVERSION_ID=\"22.04\"\n"));
    let installed = BTreeSet::from(["ca-certificates".to_owned()]);
    let good = "Inst dnsmasq-base (2.90-1 Ubuntu:24.04)\nConf dnsmasq-base (2.90-1 Ubuntu:24.04)\n";
    let plan = prereq::analyze_apt_simulation(good, &installed).unwrap();
    assert_eq!(plan.selected, vec!["dnsmasq-base=2.90-1"]);
    assert!(prereq::analyze_apt_simulation("Remv foo (1.0)\n", &installed).is_err());
    assert!(
        prereq::analyze_apt_simulation("Inst linux-image-generic (6.8.0)\n", &installed).is_err()
    );
    assert!(
        prereq::analyze_apt_simulation("Inst ca-certificates (20240203 Ubuntu)\n", &installed)
            .is_err()
    );

    #[derive(Debug)]
    struct FakeRunner;
    impl CommandRunner for FakeRunner {
        fn run(&self, spec: &CommandSpec) -> sw_machined_core::error::CoreResult<CommandOutput> {
            assert_eq!(spec.program, "dpkg-query");
            Ok(CommandOutput {
                code: 0,
                success: true,
                stdout: b"installed\t1.0\n".to_vec(),
                stderr: Vec::new(),
            })
        }
        fn run_status(&self, _spec: &CommandSpec) -> sw_machined_core::error::CoreResult<i32> {
            Ok(0)
        }
    }
    assert!(prereq::check_packages(&FakeRunner).ready);

    // Sealing
    let id = "a".repeat(32);
    let m = sealing::SealingManifest {
        reservation_id: id.clone(),
        namespace: sealing::SEALING_NAMESPACE.to_owned(),
        stage: sealing::SealingStage::Reserved,
        recipe_sha256: "b".repeat(64),
        storage_sha256: None,
    };
    assert_eq!(m.digest().unwrap().len(), 64);
    assert_eq!(
        m.stage
            .transition(sealing::SealingStage::Preparing)
            .unwrap(),
        sealing::SealingStage::Preparing
    );
    assert!(
        m.stage
            .transition(sealing::SealingStage::Published)
            .is_err()
    );

    // Instance env
    assert!(!instance_env::CONFIGURE_PY.is_empty());
    let binding = instance_env::InstanceBinding {
        machine_id: id.clone(),
        root_id: id.clone(),
        root_guid: "1001".to_owned(),
        guest_boot_id: "00000000-0000-0000-0000-000000000001".to_owned(),
        name: "dev-1".to_owned(),
        user: "dev".to_owned(),
        url_host: "dev-1.sw.localhost".to_owned(),
        ssh_host: "dev-1.sw.internal".to_owned(),
        host_alias: "172.31.240.1".to_owned(),
    };
    let (req, core_sha) = binding.build_request().unwrap();
    assert!(req.contents.contains("SOMEWHERE_BACKEND=\"firecracker\"\n"));
    let receipt = instance_env::InstanceEnvReceipt {
        binding: binding.clone(),
        core_sha256: core_sha.clone(),
        file_sha256: core_sha.clone(),
        created: true,
    };
    binding.verify_receipt(&receipt, &core_sha).unwrap();

    // Repo + mirror FSM
    let manifest = repo::RepoManifest::parse("apps/web group/web web\n").unwrap();
    assert_eq!(manifest.resolve("web").unwrap().gitlab_path, "group/web");
    assert_eq!(
        repo::next_mirror_state(repo::MirrorState::Absent, repo::MirrorEvent::CloneStarted)
            .unwrap(),
        repo::MirrorState::Cloning
    );
    assert!(repo::validate_git_ref("refs/heads/main").is_ok());
    assert!(repo::validate_git_ref("../bad").is_err());

    // Build settings
    let bs = build::BuildSettings::for_machine(8192, 2048);
    assert_eq!(bs.workers(), 2);
    assert_eq!(bs.heap_mib(), 3072);
    let merged = bs.merge_gradle_properties("foo=bar\n");
    assert!(merged.contains("foo=bar\n"));
    assert!(merged.contains("org.gradle.daemon=false\n"));
    assert_eq!(bs.merge_gradle_properties(&merged), merged);

    // Onboarding
    assert_eq!(onboarding::validate_backend("").unwrap(), "firecracker");
    assert!(onboarding::validate_backend("docker").is_err());

    // Gateway
    let gw = gateway::GatewayConfig {
        mac_ssh_target: "mac".to_owned(),
        bridge_address: "172.31.240.1".to_owned(),
        socks_port: 1080,
        database_host: "db.internal".to_owned(),
        database_port: 5432,
        registry_probe_url: "https://registry.example.test/health".to_owned(),
        git_ssh_host: "git.internal".to_owned(),
        git_ssh_port: 22,
        state_dir: "/tmp/gw".to_owned(),
    };
    gw.validate().unwrap();
    assert_eq!(gw.socks_url(), "socks5://172.31.240.1:1080");

    // Backend error mapping
    let mapped = backend::map_backend_error("host runtime missing-vm: nope", "SW_FALLBACK");
    assert_eq!(mapped.code(), "missing-vm");
    assert!(backend::is_not_found(&mapped));
}

#[test]
fn wire_types_deserialize_recorded_firecracker_fixtures() {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../providers/compute/firecracker/testdata/runtime");

    #[derive(serde::Deserialize)]
    struct Fixture<T> {
        response: FixtureResp<T>,
    }
    #[derive(serde::Deserialize)]
    struct FixtureResp<T> {
        body: T,
    }

    let status_raw = std::fs::read_to_string(fixture_dir.join("status.json")).unwrap();
    let status_fix: Fixture<sw_machined_core::protocol::Status> =
        serde_json::from_str(&status_raw).unwrap();
    assert_eq!(status_fix.response.body.protocol, 1);

    let obs_raw = std::fs::read_to_string(fixture_dir.join("observations-running.json")).unwrap();
    let obs_fix: Fixture<wire::Observations> = serde_json::from_str(&obs_raw).unwrap();
    assert!(!obs_fix.response.body.machines.is_empty());

    let page_raw = std::fs::read_to_string(fixture_dir.join("launches-page.json")).unwrap();
    let page_fix: Fixture<wire::LaunchPage> = serde_json::from_str(&page_raw).unwrap();
    assert!(!page_fix.response.body.attempts.is_empty());

    let clones_raw = std::fs::read_to_string(fixture_dir.join("generation-clones.json")).unwrap();
    let clones_fix: Fixture<Vec<wire::GenerationClone>> =
        serde_json::from_str(&clones_raw).unwrap();
    assert!(!clones_fix.response.body.is_empty());

    let stop_raw = std::fs::read_to_string(fixture_dir.join("stop.json")).unwrap();
    let stop_fix: Fixture<wire::StopReceipt> = serde_json::from_str(&stop_raw).unwrap();
    assert!(!stop_fix.response.body.machine_id.is_empty());

    let start_raw = std::fs::read_to_string(fixture_dir.join("start.json")).unwrap();
    let start_fix: Fixture<wire::LaunchAttempt> = serde_json::from_str(&start_raw).unwrap();
    assert!(!start_fix.response.body.id.is_empty());
}
