//! Unit tests for `sw-client-cli-workspace`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde_json::{Value, json};
use sw_client_cli_core::context::{CliCtx, CliIo, DaemonPaths, GlobalOptions};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::ExecRunner;
use sw_client_cli_core::shorthand::parse_go_duration;

use crate::{core_commands, dispatch, legacy_commands, plumbing_commands};

pub(super) fn test_paths(dir: &Path, sock_name: &str) -> DaemonPaths {
    let state_dir = dir.join("state");
    DaemonPaths {
        socket: dir.join(sock_name),
        store: state_dir.join("client.sqlite"),
        intents: state_dir.join("intents"),
        state_dir,
        context_name: "default".to_owned(),
        explicit_context: None,
    }
}

pub(super) fn run_cmd(
    cmds: Vec<clap::Command>,
    argv: &[&str],
    paths: DaemonPaths,
    format: Format,
    config_path: Option<PathBuf>,
) -> (
    Result<bool, sw_client_cli_core::error::CliError>,
    String,
    String,
) {
    let root = clap::Command::new("sw").subcommands(cmds);
    let matches = root.try_get_matches_from(argv).expect("parse args");
    let (sub_name, sub_matches) = matches.subcommand().expect("subcommand");
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let opts = GlobalOptions {
        config_path,
        format,
        output: format.as_str().to_owned(),
        non_interactive: true,
        no_color: true,
        ..GlobalOptions::default()
    };
    let mut ctx = CliCtx {
        opts,
        daemon: paths,
        runner: Arc::new(ExecRunner),
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let res = dispatch(&mut ctx, sub_name, sub_matches);
    (
        res,
        String::from_utf8(stdout).expect("utf8 stdout"),
        String::from_utf8(stderr).expect("utf8 stderr"),
    )
}

#[test]
fn command_groups_have_expected_names_and_build_cleanly() {
    let core_names: Vec<String> = core_commands()
        .iter()
        .map(|c| c.get_name().to_owned())
        .collect();
    assert_eq!(
        core_names,
        vec![
            "init", "up", "down", "status", "sh", "run", "logs", "open", "fs", "context", "doctor"
        ]
    );
    let plumbing_names: Vec<String> = plumbing_commands()
        .iter()
        .map(|c| c.get_name().to_owned())
        .collect();
    assert_eq!(plumbing_names, vec!["fanout", "attach"]);

    let legacy_names: Vec<String> = legacy_commands()
        .iter()
        .map(|c| c.get_name().to_owned())
        .collect();
    assert_eq!(
        legacy_names,
        vec![
            "connect",
            "exec",
            "env",
            "dev",
            "offload",
            "readiness",
            "transfer",
            "artifacts"
        ]
    );
    for c in legacy_commands() {
        assert!(
            c.is_hide_set(),
            "legacy command {} must be hidden",
            c.get_name()
        );
    }

    // Build full clap tree with debug_assert to catch duplicate flags/aliases.
    let root = clap::Command::new("sw")
        .subcommands(core_commands())
        .subcommands(plumbing_commands())
        .subcommands(legacy_commands());
    root.debug_assert();
}

#[test]
fn dispatch_returns_false_for_unknown_command() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dummy = clap::Command::new("other").get_matches_from(["other"]);
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = CliCtx {
        opts: GlobalOptions::default(),
        daemon: test_paths(dir.path(), "missing.sock"),
        runner: Arc::new(ExecRunner),
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    assert!(!dispatch(&mut ctx, "other", &dummy).expect("dispatch"));
}

#[test]
fn timeout_flags_accept_go_durations_and_integer_seconds() {
    let root = clap::Command::new("sw")
        .subcommands(core_commands())
        .subcommands(plumbing_commands())
        .subcommands(legacy_commands());

    for argv in [
        vec!["sw", "run", "--timeout", "1m30s", "test"],
        vec!["sw", "run", "--timeout", "30", "test"],
        vec![
            "sw",
            "fs",
            "run",
            "--timeout",
            "1m30s",
            "m1",
            "--",
            "echo",
            "hi",
        ],
        vec![
            "sw",
            "fs",
            "run",
            "--timeout",
            "30",
            "m1",
            "--",
            "echo",
            "hi",
        ],
        vec![
            "sw",
            "fs",
            "eval",
            "--timeout",
            "500ms",
            "m1",
            "--code",
            "1+1",
        ],
        vec!["sw", "exec", "--timeout", "1m30s", "m1", "--", "ls"],
        vec![
            "sw",
            "fanout",
            "--jobs",
            "0-1",
            "--timeout",
            "2m",
            "--",
            "echo",
            "{n}",
        ],
        vec!["sw", "offload", "run", "--timeout", "45s", "build"],
    ] {
        let m = root
            .clone()
            .try_get_matches_from(&argv)
            .unwrap_or_else(|e| panic!("failed {argv:?}: {e}"));
        let (_, sub) = m.subcommand().expect("sub");
        let raw = sub
            .try_get_one::<String>("timeout")
            .ok()
            .flatten()
            .or_else(|| {
                sub.subcommand()
                    .and_then(|(_, s)| s.try_get_one::<String>("timeout").ok().flatten())
            })
            .expect("timeout flag");
        assert!(
            parse_go_duration(raw).is_ok(),
            "invalid duration {raw:?} in {argv:?}"
        );
    }
    assert_eq!(
        parse_go_duration("1m30s").expect("dur"),
        Duration::from_secs(90)
    );
    assert_eq!(
        parse_go_duration("30").expect("dur"),
        Duration::from_secs(30)
    );
}

#[test]
fn docker_fallback_socket_order_matches_provider_exactly() {
    let xdg = Path::new("/run/user/1000");
    let home = Path::new("/home/alice");
    assert_eq!(
        crate::init::docker_fallback_sockets_linux(Some(xdg), Some(home)),
        vec![
            PathBuf::from("/run/user/1000/docker.sock"),
            PathBuf::from("/home/alice/.docker/run/docker.sock"),
            PathBuf::from("/home/alice/.orbstack/run/docker.sock"),
            PathBuf::from("/home/alice/.colima/default/docker.sock"),
            PathBuf::from("/var/run/docker.sock"),
            PathBuf::from("/home/alice/.rd/docker.sock"),
        ]
    );
    let mac_home = Path::new("/Users/alice");
    assert_eq!(
        crate::init::docker_fallback_sockets_darwin(Some(mac_home)),
        vec![
            PathBuf::from("/Users/alice/.docker/run/docker.sock"),
            PathBuf::from("/Users/alice/.orbstack/run/docker.sock"),
            PathBuf::from("/Users/alice/.colima/default/docker.sock"),
            PathBuf::from("/var/run/docker.sock"),
            PathBuf::from("/Users/alice/.rd/docker.sock"),
        ]
    );

    // DOCKER_HOST fails closed with zero fallback.
    let rt_tcp = crate::init::resolve_docker_runtime(
        Some("tcp://127.0.0.1:2375"),
        Some(xdg),
        Some(home),
        false,
        |_| true,
    );
    assert!(!rt_tcp.available);
    assert!(rt_tcp.detail.contains("DOCKER_HOST"));

    let rt_unix_missing = crate::init::resolve_docker_runtime(
        Some("unix:///missing/docker.sock"),
        Some(xdg),
        Some(home),
        false,
        |p| p == Path::new("/var/run/docker.sock"),
    );
    assert!(!rt_unix_missing.available);
    assert_eq!(
        rt_unix_missing.socket.as_deref(),
        Some("/missing/docker.sock")
    );
}

#[test]
fn init_detects_stack_and_writes_manifest_and_mcp() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .expect("cargo");
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts":{"dev":"vite","test":"vitest"}}"#,
    )
    .expect("pkg");
    std::fs::write(dir.path().join("pnpm-lock.yaml"), "").expect("lock");
    let mcp_path = dir.path().join("mcp.json");
    let (res, out, _) = run_cmd(
        core_commands(),
        &[
            "sw",
            "init",
            "--dir",
            dir.path().to_str().expect("utf8"),
            "--mcp-config",
            mcp_path.to_str().expect("utf8"),
        ],
        test_paths(dir.path(), "absent.sock"),
        Format::Json,
        None,
    );
    assert!(res.is_ok(), "init failed: {res:?}");
    let val: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(val["mcp_registered"], true);
    assert!(dir.path().join("somewhere.toml").is_file());
    let mcp: Value =
        serde_json::from_slice(&std::fs::read(&mcp_path).expect("read mcp")).expect("mcp json");
    assert_eq!(mcp["mcpServers"]["somewhere"]["args"][0], "mcp");
    let toml_text = std::fs::read_to_string(dir.path().join("somewhere.toml")).expect("toml");
    assert!(toml_text.contains("rust"));
    assert!(toml_text.contains("pnpm"));
}

#[test]
fn context_crud_roundtrip_works_in_json_and_table() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("config.toml");
    let map_dir = dir.path().join("work-repo");
    std::fs::create_dir_all(&map_dir).expect("mkdir");
    let paths = test_paths(dir.path(), "absent.sock");

    // create
    let (res, out, _) = run_cmd(
        core_commands(),
        &[
            "sw",
            "context",
            "create",
            "work",
            "--vpn-mode",
            "external",
            "--vpn-profile",
            "corp",
            "--provider",
            "local",
            "--default",
        ],
        paths.clone(),
        Format::Json,
        Some(cfg_path.clone()),
    );
    assert!(res.is_ok(), "create failed: {res:?}");
    let created: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(created["name"], "work");
    assert_eq!(created["default"], true);

    // map
    let (res, _, _) = run_cmd(
        core_commands(),
        &[
            "sw",
            "context",
            "map",
            "work",
            map_dir.to_str().expect("utf8"),
        ],
        paths.clone(),
        Format::Table,
        Some(cfg_path.clone()),
    );
    assert!(res.is_ok(), "map failed: {res:?}");

    // use
    let (res, _, _) = run_cmd(
        core_commands(),
        &["sw", "context", "use", "work"],
        paths.clone(),
        Format::Json,
        Some(cfg_path.clone()),
    );
    assert!(res.is_ok(), "use failed: {res:?}");

    // list
    let (res, out, _) = run_cmd(
        core_commands(),
        &["sw", "context", "list"],
        paths.clone(),
        Format::Json,
        Some(cfg_path.clone()),
    );
    assert!(res.is_ok(), "list failed: {res:?}");
    let rows: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(rows[0]["name"], "work");
    assert_eq!(rows[0]["active"], true);

    // current & show
    let (res, out, _) = run_cmd(
        core_commands(),
        &["sw", "context", "current"],
        paths.clone(),
        Format::Table,
        Some(cfg_path.clone()),
    );
    assert!(res.is_ok());
    assert_eq!(out.trim(), "work");

    let (res, out, _) = run_cmd(
        core_commands(),
        &["sw", "context", "show"],
        paths.clone(),
        Format::Yaml,
        Some(cfg_path.clone()),
    );
    assert!(res.is_ok());
    assert!(out.contains("name: work"));

    // unmap, clear, remove
    assert!(
        run_cmd(
            core_commands(),
            &["sw", "context", "unmap", map_dir.to_str().expect("utf8")],
            paths.clone(),
            Format::Json,
            Some(cfg_path.clone()),
        )
        .0
        .is_ok()
    );
    assert!(
        run_cmd(
            core_commands(),
            &["sw", "context", "clear"],
            paths.clone(),
            Format::Json,
            Some(cfg_path.clone()),
        )
        .0
        .is_ok()
    );
    assert!(
        run_cmd(
            core_commands(),
            &["sw", "context", "remove", "work"],
            paths,
            Format::Json,
            Some(cfg_path),
        )
        .0
        .is_ok()
    );
}

#[test]
fn fs_helpers_and_tar_gz_roundtrip_work_and_block_traversal() {
    assert_eq!(crate::fs::parse_line_range("").expect("empty"), (0, 0));
    assert_eq!(crate::fs::parse_line_range("5").expect("single"), (5, 5));
    assert_eq!(
        crate::fs::parse_line_range("10:20").expect("range"),
        (10, 20)
    );
    assert_eq!(crate::fs::parse_line_range(":15").expect("head"), (1, 15));
    assert_eq!(crate::fs::parse_line_range("7:").expect("tail"), (7, 0));
    assert!(crate::fs::parse_line_range("20:10").is_err());

    let diff = crate::fs::unified_diff("a.txt", "hello\nworld\n", "hello\nrust\n");
    assert!(diff.contains("--- a/a.txt"));
    assert!(diff.contains("-world"));
    assert!(diff.contains("+rust"));

    let src = tempfile::tempdir().expect("src");
    let dst = tempfile::tempdir().expect("dst");
    std::fs::create_dir_all(src.path().join("sub")).expect("mkdir");
    std::fs::write(src.path().join("sub/file.txt"), "payload").expect("write");
    std::fs::create_dir_all(src.path().join(".git")).expect("mkdir git");
    std::fs::write(src.path().join(".git/HEAD"), "ref: refs/heads/main").expect("git head");

    let (gz, files, sha) = crate::fs_sync::build_tar_gz(src.path(), &[], 1 << 20).expect("tar");
    assert_eq!(files, vec!["sub/file.txt"]);
    assert_eq!(sha.len(), 64);

    let extracted = crate::fs_sync::extract_tar_gz_safe(&gz, dst.path()).expect("extract");
    assert_eq!(extracted, vec!["sub/file.txt"]);
    assert_eq!(
        std::fs::read_to_string(dst.path().join("sub/file.txt")).expect("read"),
        "payload"
    );

    // Reject path traversal entry inside gzipped tar (crafted raw ustar header since
    // `tar::Builder::append_data` refuses `..` segments when writing).
    let mut evil = Vec::new();
    {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(&mut evil, flate2::Compression::default());
        let data = b"nope";
        let mut hdr = [0u8; 512];
        hdr[0..13].copy_from_slice(b"../escape.txt");
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(b"00000000004\0");
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{cksum:06o}\0 ");
        hdr[148..156].copy_from_slice(cksum_str.as_bytes());
        enc.write_all(&hdr).expect("hdr");
        let mut block = [0u8; 512];
        block[..data.len()].copy_from_slice(data);
        enc.write_all(&block).expect("data");
        enc.write_all(&[0u8; 1024]).expect("eof");
        enc.finish().expect("finish");
    }
    let err = crate::fs_sync::extract_tar_gz_safe(&evil, dst.path()).expect_err("must reject");
    assert_eq!(err.code, "SW_TRANSFER_PATH_UNSAFE");
}

#[test]
fn down_dirty_guard_and_parsers_validate_strictly() {
    let row = json!({ "machine": "boat/demo", "fleet": { "name": "demo", "provider": "boat" } });
    // Empty result must fail closed.
    assert!(crate::down::inspect_strict_git_observe_result(&Value::Null, &row, &[]).is_err());

    // Dirty > 0 fails closed.
    let dirty = json!({
        "machines_observed": 1,
        "claims": [
            { "machine": "boat/demo", "subject": "machine/boat/demo/repo/app", "type": "dirty", "object": 2 },
            { "machine": "boat/demo", "subject": "machine/boat/demo/repo/app", "type": "ahead", "object": 0 },
            { "machine": "boat/demo", "subject": "machine/boat/demo/repo/app", "type": "checked_out", "object": "machine/boat/demo/branch/main" }
        ]
    });
    let err = crate::down::inspect_strict_git_observe_result(&dirty, &row, &[]).expect_err("dirty");
    assert_eq!(err.code, "SW_DOWN_DIRTY_WORKSPACE");

    // Clean checkout passes.
    let clean = json!({
        "machines_observed": 1,
        "claims": [
            { "machine": "boat/demo", "subject": "machine/boat/demo/repo/app", "type": "dirty", "object": 0 },
            { "machine": "boat/demo", "subject": "machine/boat/demo/repo/app", "type": "ahead", "object": 0 },
            { "machine": "boat/demo", "subject": "machine/boat/demo/repo/app", "type": "checked_out", "object": "machine/boat/demo/branch/main" },
            { "machine": "boat/demo", "subject": "machine/boat/demo/repo/app", "type": "path", "object": "/workspace/app" }
        ]
    });
    assert!(
        crate::down::inspect_strict_git_observe_result(
            &clean,
            &row,
            &["/workspace/app".to_owned()]
        )
        .is_ok()
    );

    // Parsers.
    assert_eq!(
        crate::fanout::parse_jobs("0-2,intro").expect("jobs"),
        vec!["0", "1", "2", "intro"]
    );
    assert_eq!(
        crate::fanout::parse_jobs("001-003").expect("padded"),
        vec!["001", "002", "003"]
    );
    assert_eq!(
        crate::attach::parse_attach_port(":3000").expect("port"),
        3000
    );
    assert!(crate::attach::parse_attach_port("80").is_err());
    let (ek, ak) = crate::attach::derive_attach_keys(Some("my-key")).expect("keys");
    assert_eq!(ek.as_deref(), Some("my-key-enroll"));
    assert_eq!(ak.as_deref(), Some("my-key-attach"));
    assert!(crate::logs::parse_since_instant("10m").is_ok());
    assert!(crate::logs::parse_since_instant("2026-11-04T09:00:00Z").is_ok());
    assert!(crate::logs::parse_since_instant("yesterday").is_err());
    assert!(
        crate::run::verify_artifact_digest(
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
        .is_ok()
    );
}
