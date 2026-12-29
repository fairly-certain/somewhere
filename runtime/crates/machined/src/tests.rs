//! Unit tests for command tree, output schema, binary verification, group lookup,
//! and fixture-rooted `/etc/somewhere/role` safety invariants.

use std::io::Cursor;

use crate::cli::run;
use crate::cmd_tree::build_root_command;
use crate::dispatch_internal::parse_group_gid;
use crate::output::{EMBEDDED_INSTALL_RUNTIME_LINUX, EMBEDDED_PREREQUISITES_LINUX};
use crate::verify_bin::{BinaryKind, detect_platform, verify_binary};
use sw_machined_core::fs::sha256_hex;

#[test]
fn clap_command_tree_debug_assert() {
    build_root_command().debug_assert();
}

#[test]
fn version_json_schema() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    run(
        ["sw-machined", "version", "--output", "json"],
        Cursor::new([]),
        &mut out,
        &mut err,
    )
    .unwrap();
    let val: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(val["product"], "somewhere");
    assert_eq!(val["command"], "somewhere");
    assert!(val["version"].is_string());
    assert!(val["commit"].is_string());
    assert!(val["build_date"].is_string());
    assert!(val["go_version"].is_string());
    assert!(matches!(val["os"].as_str(), Some("linux" | "darwin")));
    assert!(matches!(val["arch"].as_str(), Some("amd64" | "arm64")));
}

#[test]
fn release_info_json_schema_and_hashes() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    run(
        [
            "sw-machined",
            "host",
            "runtime",
            "release-info",
            "--output",
            "json",
        ],
        Cursor::new([]),
        &mut out,
        &mut err,
    )
    .unwrap();
    let val: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(val["version"]["product"], "somewhere");
    assert_eq!(val["version"]["command"], "somewhere");
    assert_eq!(val["runtime"]["protocol"], 1);
    assert_eq!(val["runtime"]["registry_schema"], 72);
    assert_eq!(val["runtime"]["capabilities"].as_array().unwrap().len(), 75);
    assert_eq!(
        val["installer_sha256"],
        sha256_hex(EMBEDDED_INSTALL_RUNTIME_LINUX)
    );
    assert_eq!(
        val["prerequisites_sha256"],
        sha256_hex(EMBEDDED_PREREQUISITES_LINUX)
    );
}

#[test]
fn invalid_usage_returns_exit_code_2() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let res = run(
        ["sw-machined", "--no-such-flag"],
        Cursor::new([]),
        &mut out,
        &mut err,
    );
    assert_eq!(res.unwrap_err().exit_code, 2);
}

#[test]
fn parse_group_gid_finds_sw_admin() {
    let sample = "# comment\nroot:x:0:\nsw-admin:x:987:alice,bob\n";
    assert_eq!(parse_group_gid(sample, "sw-admin").unwrap(), 987);
    assert_eq!(parse_group_gid(sample, "root").unwrap(), 0);
    assert!(parse_group_gid(sample, "missing").is_err());
}

#[test]
fn detect_platform_elf_and_macho() {
    let mut elf_amd64 = [0u8; 64];
    elf_amd64[0..4].copy_from_slice(b"\x7fELF");
    elf_amd64[4] = 2;
    elf_amd64[5] = 1;
    elf_amd64[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf_amd64[18..20].copy_from_slice(&62u16.to_le_bytes());
    assert_eq!(detect_platform(&elf_amd64).unwrap(), "linux-amd64");

    let mut elf_arm64 = elf_amd64;
    elf_arm64[18..20].copy_from_slice(&183u16.to_le_bytes());
    assert_eq!(detect_platform(&elf_arm64).unwrap(), "linux-arm64");

    let mut macho_arm64 = [0u8; 64];
    macho_arm64[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho_arm64[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    assert_eq!(detect_platform(&macho_arm64).unwrap(), "darwin-arm64");

    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("fake-elf");
    std::fs::write(&bin, elf_amd64).unwrap();
    assert!(verify_binary(&bin, "linux-amd64", BinaryKind::RuntimeBinary).is_ok());
    assert!(verify_binary(&bin, "linux-arm64", BinaryKind::RuntimeBinary).is_err());
    assert!(verify_binary(&bin, "darwin-arm64", BinaryKind::GuestAgent).is_err());
    assert!(verify_binary(&bin, "", BinaryKind::RuntimeBinary).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn host_role_fixture_safety_checks() {
    use std::os::unix::fs::PermissionsExt as _;

    use rustix::fs::{Mode, OFlags, openat};

    use crate::role::host_marker_at;

    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc");
    std::fs::create_dir(&etc).unwrap();
    std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o755)).unwrap();

    let uid = rustix::process::geteuid().as_raw();
    let root_fd = openat(
        rustix::fs::CWD,
        tmp.path(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();

    // Missing /etc/somewhere: inspect returns false without creating it.
    assert!(!host_marker_at(&root_fd, false, Some(uid)).unwrap());
    assert!(!etc.join("somewhere").exists());

    // Apply creates /etc/somewhere/role with "host\n" and mode 0644.
    assert!(host_marker_at(&root_fd, true, Some(uid)).unwrap());
    let role_path = etc.join("somewhere").join("role");
    assert_eq!(std::fs::read_to_string(&role_path).unwrap(), "host\n");
    assert_eq!(
        std::fs::symlink_metadata(&role_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );

    // Idempotent replay succeeds.
    assert!(host_marker_at(&root_fd, true, Some(uid)).unwrap());
    assert!(host_marker_at(&root_fd, false, Some(uid)).unwrap());

    // Refuse hardlink.
    let link_path = etc.join("somewhere").join("role-hardlink");
    std::fs::hard_link(&role_path, &link_path).unwrap();
    assert!(host_marker_at(&root_fd, true, Some(uid)).is_err());
    std::fs::remove_file(&link_path).unwrap();

    // Refuse guest marker.
    std::fs::write(&role_path, "guest\n").unwrap();
    std::fs::set_permissions(&role_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(host_marker_at(&root_fd, true, Some(uid)).is_err());

    // Refuse wrong mode.
    std::fs::write(&role_path, "host\n").unwrap();
    std::fs::set_permissions(&role_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(host_marker_at(&root_fd, true, Some(uid)).is_err());

    // Refuse symlink.
    std::fs::remove_file(&role_path).unwrap();
    let target = tmp.path().join("other");
    std::fs::write(&target, "host\n").unwrap();
    std::os::unix::fs::symlink(&target, &role_path).unwrap();
    assert!(host_marker_at(&root_fd, true, Some(uid)).is_err());
    std::fs::remove_file(&role_path).unwrap();

    // Refuse foreign UID expectation.
    assert!(host_marker_at(&root_fd, true, Some(uid.wrapping_add(1))).is_err());

    // Refuse world-writable /etc/somewhere directory.
    std::fs::set_permissions(
        etc.join("somewhere"),
        std::fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    assert!(host_marker_at(&root_fd, true, Some(uid)).is_err());
}

#[cfg(unix)]
struct CapturedRequest {
    method: String,
    path: String,
    body: serde_json::Value,
}

#[cfg(unix)]
fn with_mock_unix_server(expected_count: usize, f: impl FnOnce(&str)) -> Vec<CapturedRequest> {
    use std::io::{BufRead, BufReader, Read as _, Write as _};
    use std::os::unix::net::UnixListener;

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("mock.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let handle = std::thread::spawn(move || {
        let mut captured = Vec::with_capacity(expected_count);
        for _ in 0..expected_count {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_owned();
            let path = parts.next().unwrap_or("").to_owned();

            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line == "\n" || line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body_bytes = vec![0u8; content_length];
            if content_length > 0 {
                reader.read_exact(&mut body_bytes).unwrap();
            }
            let body = if body_bytes.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::from_slice(&body_bytes).unwrap()
            };
            captured.push(CapturedRequest { method, path, body });

            let mut stream = reader.into_inner();
            let resp_body = b"{}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Sw-Runtime-Protocol: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.write_all(resp_body).unwrap();
            stream.flush().unwrap();
        }
        captured
    });

    f(sock_path.to_str().unwrap());
    handle.join().unwrap()
}

#[cfg(unix)]
#[test]
fn storage_and_network_default_dry_run_and_apply() {
    let captured = with_mock_unix_server(10, |sock| {
        let cases: &[&[&str]] = &[
            &["storage", "init", "--capacity-gib", "100"],
            &["storage", "init", "--capacity-gib", "100", "--apply"],
            &["network", "init", "--subnet", "10.99.0.0/24"],
            &["network", "init", "--subnet", "10.99.0.0/24", "--apply"],
            &["network", "services"],
            &["network", "services", "--apply"],
            &["network", "firewall"],
            &["network", "firewall", "--apply"],
            &["network", "resolver"],
            &["network", "resolver", "--apply"],
        ];
        for case in cases {
            let mut args = vec!["sw-machined", "host", "runtime"];
            args.extend_from_slice(case);
            args.extend_from_slice(&["--socket", sock, "--output", "json"]);
            let mut out = Vec::new();
            let mut err = Vec::new();
            run(args, Cursor::new([]), &mut out, &mut err).unwrap();
        }
    });

    let expected = [
        ("POST", "/v1/storage/plan"),
        ("POST", "/v1/storage/initialise"),
        ("POST", "/v1/network/plan"),
        ("POST", "/v1/network/initialise"),
        ("GET", "/v1/network/services/plan"),
        ("POST", "/v1/network/services"),
        ("GET", "/v1/network/firewall/plan"),
        ("POST", "/v1/network/firewall"),
        ("GET", "/v1/network/resolver/plan"),
        ("POST", "/v1/network/resolver"),
    ];
    assert_eq!(captured.len(), expected.len());
    for (req, (method, path)) in captured.iter().zip(expected) {
        assert_eq!(req.method, method);
        assert_eq!(req.path, path);
    }
    assert_eq!(captured[0].body["capacity_gib"], 100);
    assert_eq!(captured[0].body["state_quota_gib"], 50);
    assert_eq!(captured[1].body["capacity_gib"], 100);
    assert_eq!(captured[1].body["state_quota_gib"], 50);
}

#[cfg(unix)]
#[test]
fn stop_destroy_canary_stop_and_retire_processes_send_force() {
    let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let req_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let captured = with_mock_unix_server(6, |sock| {
        let cases: Vec<Vec<&str>> = vec![
            vec!["stop", id],
            vec!["stop", id, "--force"],
            vec!["destroy", id, "--request-id", req_id],
            vec!["destroy", id, "--force", "--request-id", req_id],
            vec!["canary-stop", id, "--force"],
            vec!["retire-processes", id, "--force", "--request-id", req_id],
        ];
        for case in cases {
            let mut args = vec!["sw-machined", "host", "runtime"];
            args.extend(case);
            args.extend_from_slice(&["--socket", sock, "--output", "json"]);
            let mut out = Vec::new();
            let mut err = Vec::new();
            run(args, Cursor::new([]), &mut out, &mut err).unwrap();
        }
    });

    assert_eq!(captured[0].path, format!("/v1/machines/{id}/stop"));
    assert_eq!(captured[0].body["force"], false);
    assert_eq!(captured[1].path, format!("/v1/machines/{id}/stop"));
    assert_eq!(captured[1].body["force"], true);
    assert_eq!(captured[2].path, format!("/v1/machines/{id}/destroy"));
    assert_eq!(captured[2].body["force"], false);
    assert_eq!(captured[2].body["request_id"], req_id);
    assert_eq!(captured[3].path, format!("/v1/machines/{id}/destroy"));
    assert_eq!(captured[3].body["force"], true);
    assert_eq!(captured[3].body["request_id"], req_id);
    assert_eq!(captured[4].path, format!("/v1/machines/{id}/canary-stop"));
    assert_eq!(captured[4].body["force"], true);
    assert_eq!(
        captured[5].path,
        format!("/v1/machine-destruction-reservations/{id}/retire-processes")
    );
    assert_eq!(captured[5].body["force"], true);
    assert_eq!(captured[5].body["request_id"], req_id);
}

#[test]
fn inspect_build_work_hashes_companion_not_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let companion = tmp.path().join("sw-companion");
    std::fs::write(&companion, b"companion-binary-bytes").unwrap();
    let companion_sha = sha256_hex(b"companion-binary-bytes");

    let make_manifest = |sha: &str| {
        let f_sha = "4".repeat(64);
        serde_json::json!({
            "schema": 1,
            "build_id": "a".repeat(32),
            "inputs_sha256": "1".repeat(64),
            "build_sha256": "2".repeat(64),
            "source_sha256": "3".repeat(64),
            "companion_sha256": sha,
            "target": {
                "machine_id": "b".repeat(32),
                "root_id": "c".repeat(32),
                "root_guid": "1",
                "guest_user": "forge",
                "guest_machine_id": "d".repeat(32),
                "kernel_release": "6.12.0",
                "platform": "linux-amd64",
                "url_host": "example.invalid",
                "host_alias": "builder",
            },
            "files": [
                { "name": "plan/build-plan.json", "bytes": 10, "sha256": f_sha },
                { "name": "inputs/inputs.json", "bytes": 10, "sha256": f_sha },
                { "name": "inputs/input-plan.json", "bytes": 10, "sha256": f_sha },
                { "name": "inputs/provision.tar", "bytes": 10, "sha256": f_sha },
            ],
            "total_bytes": 40
        })
    };

    let manifest_path = tmp.path().join("manifest.json");
    let raw_good = serde_json::to_vec(&make_manifest(&companion_sha)).unwrap();
    std::fs::write(&manifest_path, &raw_good).unwrap();

    let mut out = Vec::new();
    let mut err = Vec::new();
    let ok = run(
        [
            "sw-machined",
            "internal",
            "inspect-build-work",
            "--dir",
            tmp.path().to_str().unwrap(),
            "--companion",
            companion.to_str().unwrap(),
            "--output",
            "json",
        ],
        Cursor::new([]),
        &mut out,
        &mut err,
    );
    assert!(ok.is_ok(), "unexpected error: {ok:?}");

    // Manifest containing its own SHA-256 must fail companion verification.
    let self_sha = sha256_hex(&raw_good);
    let raw_bad = serde_json::to_vec(&make_manifest(&self_sha)).unwrap();
    std::fs::write(&manifest_path, &raw_bad).unwrap();
    let bad = run(
        [
            "sw-machined",
            "internal",
            "inspect-build-work",
            "--dir",
            tmp.path().to_str().unwrap(),
            "--companion",
            companion.to_str().unwrap(),
            "--output",
            "json",
        ],
        Cursor::new([]),
        &mut Vec::new(),
        &mut Vec::new(),
    );
    assert!(bad.is_err());
}

#[test]
fn internal_base_ops_validate_distinct_payload_types() {
    let tmp = tempfile::tempdir().unwrap();
    let data_inputs = tmp.path().join("data_inputs.json");
    std::fs::write(
        &data_inputs,
        serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "build_plan_sha256": "a".repeat(64),
            "build_result_sha256": "b".repeat(64),
            "companion_sha256": "c".repeat(64),
            "database_host": "db.internal",
            "database_port": 5432,
            "local_database_host": "127.0.0.1",
            "local_database_port": 15432,
            "local_database_name": "app",
            "remote_database_name": "app",
            "selection_policy": "tenant-slice-v1"
        }))
        .unwrap(),
    )
    .unwrap();

    // BaseDataInputs payload is rejected by prepare-application-builder (expects SealingInputs).
    let wrong_op = run(
        [
            "sw-machined",
            "internal",
            "prepare-application-builder",
            "--manifest",
            data_inputs.to_str().unwrap(),
        ],
        Cursor::new([]),
        &mut Vec::new(),
        &mut Vec::new(),
    );
    assert!(wrong_op.is_err());
}
