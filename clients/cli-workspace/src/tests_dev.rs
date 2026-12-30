//! Unit and mock-daemon tests for `sw dev` state/gc and Phase 1 blocking fixes.

#[path = "tests_dev_mock.rs"]
mod mock;
pub(super) use mock::{FakeGitRunner, MockDaemon, run_with_runner};

use std::path::Path;
use std::sync::Arc;

use serde_json::{Value, json};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::CommandRunner;

use crate::dev_state::{
    DEV_SYNCED_KIND_FILE, DEV_SYNCED_KIND_SYMLINK, DevHashManifest, DevState,
    default_dev_machine_name, default_dev_repo_dir, dev_hash_manifest_path, dev_state_path,
    hash_dev_sync_entry, is_dev_sandbox_name, load_dev_hash_manifest, load_dev_state,
    parse_dev_state_bytes, save_dev_hash_manifest, save_dev_state, shell_quote_remote_path,
    split_target_provider,
};
use crate::legacy_commands;
use crate::tests::test_paths;

#[test]
fn dev_state_env_json_roundtrip_and_shell_char_rejection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env_path = dev_state_path(dir.path());
    let st = DevState {
        target: "boat-dev/rdev-demo".to_owned(),
        repo_dir: "~/workspace/demo".to_owned(),
        base_sha: "abc1234567".to_owned(),
        worktree_path: "/tmp/demo".to_owned(),
    };
    save_dev_state(&env_path, &st).expect("save env");
    let (loaded, bound) = load_dev_state(&env_path).expect("load env");
    assert!(bound);
    assert_eq!(loaded, st);

    let json_bytes = serde_json::to_vec(&st).expect("json");
    let (from_json, bound_j) = parse_dev_state_bytes(&env_path, &json_bytes).expect("parse json");
    assert!(bound_j);
    assert_eq!(from_json, st);

    assert_eq!(
        parse_dev_state_bytes(&env_path, b"BAD_LINE_NO_EQ\n")
            .expect_err("invalid line")
            .code,
        "SW_DEV_STATE_INVALID"
    );
    assert_eq!(
        parse_dev_state_bytes(&env_path, b"UNKNOWN_KEY='x'\n")
            .expect_err("unknown key")
            .code,
        "SW_DEV_STATE_INVALID"
    );
    for ch in ['\'', '$', '`', '\\', '\r', '\n'] {
        let bad = DevState {
            target: format!("boat/rdev{ch}x"),
            ..st.clone()
        };
        assert_eq!(
            save_dev_state(&env_path, &bad)
                .expect_err("must reject forbidden char")
                .code,
            "SW_DEV_STATE_INVALID"
        );
    }

    let mut manifest = DevHashManifest {
        version: 1,
        target: "boat-dev/rdev-demo".to_owned(),
        repo_dir: "~/workspace/demo".to_owned(),
        base_sha: "deadbeef".to_owned(),
        tracked_dirty: vec!["b.rs".to_owned(), "a.rs".to_owned(), "b.rs".to_owned()],
        ..DevHashManifest::default()
    };
    let mpath = dev_hash_manifest_path(dir.path());
    save_dev_hash_manifest(&mpath, &mut manifest).expect("save manifest");
    let got_m = load_dev_hash_manifest(&mpath).expect("load manifest");
    assert_eq!(got_m.tracked_dirty, vec!["a.rs", "b.rs"]);

    std::fs::write(dir.path().join("hello.txt"), "abc").expect("write");
    let entry = hash_dev_sync_entry(dir.path(), "hello.txt")
        .expect("hash")
        .expect("exists");
    assert_eq!(entry.kind, DEV_SYNCED_KIND_FILE);
    assert_eq!(
        entry.sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("hello.txt", dir.path().join("link.txt")).expect("symlink");
        let sym = hash_dev_sync_entry(dir.path(), "link.txt")
            .expect("hash link")
            .expect("link exists");
        assert_eq!(sym.kind, DEV_SYNCED_KIND_SYMLINK);
        assert_eq!(sym.link, "hello.txt");
    }

    assert_eq!(
        default_dev_machine_name(Path::new("/a/My_Repo")),
        "rdev-my-repo"
    );
    assert_eq!(
        default_dev_repo_dir(Path::new("/a/My_Repo")),
        "~/workspace/my-repo"
    );
    assert_eq!(
        shell_quote_remote_path("~/work/a b"),
        "\"$HOME/\"'work/a b'"
    );
    assert_eq!(
        split_target_provider("boat-dev/rdev-x"),
        ("boat-dev", "rdev-x")
    );
    assert!(is_dev_sandbox_name("boat/rdev-abc"));
    assert!(is_dev_sandbox_name("fdev-xyz"));
    assert!(!is_dev_sandbox_name("boat/web-app"));
}

#[test]
fn dev_status_down_and_gc_dry_run_use_real_state_and_mock_daemon() {
    let dir = tempfile::tempdir().expect("tempdir");
    let git_dir = dir.path().join(".git");
    std::fs::create_dir_all(&git_dir).expect("mkdir .git");
    save_dev_state(
        &dev_state_path(&git_dir),
        &DevState {
            target: "boat-dev/rdev-kept".to_owned(),
            repo_dir: "~/workspace/demo".to_owned(),
            base_sha: "1234567890abcdef".to_owned(),
            worktree_path: dir.path().display().to_string(),
        },
    )
    .expect("save state");
    let runner: Arc<dyn CommandRunner> = Arc::new(FakeGitRunner {
        repo_root: dir.path().to_path_buf(),
        git_dir: git_dir.clone(),
        head_sha: "1234567890abcdef".to_owned(),
        worktrees: vec![dir.path().to_path_buf()],
    });

    // dev status (table + json)
    let (res, out, _) = run_with_runner(
        legacy_commands(),
        &["sw", "dev", "status"],
        test_paths(dir.path(), "absent.sock"),
        Format::Table,
        Arc::clone(&runner),
        &[],
        false,
    );
    assert!(res.is_ok(), "status failed: {res:?}");
    assert!(
        out.contains("target=boat-dev/rdev-kept repo_dir=~/workspace/demo base=1234567890abcdef")
    );

    // dev down --dry-run
    let (res, out, _) = run_with_runner(
        legacy_commands(),
        &["sw", "dev", "down", "--dry-run"],
        test_paths(dir.path(), "absent.sock"),
        Format::Table,
        Arc::clone(&runner),
        &[],
        false,
    );
    assert!(res.is_ok(), "down failed: {res:?}");
    assert!(out.contains("action=down target=boat-dev/rdev-kept"));

    // dev gc --dry-run against mock Unix socket
    let srv = MockDaemon::start(
        dir.path(),
        "gc.sock",
        vec![
            json!({"machine": "boat-dev/rdev-kept", "provider_instance": "boat-dev", "fleet": {"name": "rdev-kept", "provider": "boat-dev"}}),
            json!({"machine": "boat-dev/rdev-orphan", "provider_instance": "boat-dev", "fleet": {"name": "rdev-orphan", "provider": "boat-dev"}}),
            json!({"machine": "boat-dev/fdev-stale", "provider_instance": "boat-dev", "fleet": {"name": "fdev-stale", "provider": "boat-dev"}}),
            json!({"machine": "docker/my-app", "provider_instance": "docker", "fleet": {"name": "my-app", "provider": "docker"}}),
        ],
    );
    let (res, out, _) = run_with_runner(
        legacy_commands(),
        &["sw", "dev", "gc", "--dry-run"],
        srv.paths.clone(),
        Format::Json,
        runner,
        &[],
        false,
    );
    assert!(res.is_ok(), "gc failed: {res:?}");
    let doc: Value = serde_json::from_str(&out).expect("gc json");
    assert_eq!(doc["kept"].as_array().expect("kept").len(), 1);
    assert_eq!(doc["kept"][0]["target"], "boat-dev/rdev-kept");
    assert_eq!(doc["orphans"].as_array().expect("orphans").len(), 2);
}
