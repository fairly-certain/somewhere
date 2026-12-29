use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use jiff::Timestamp;

use crate::harness::HarnessCache;
use crate::harness_key::{
    DEV_PROFILE, GATES_PROFILE, HarnessSpec, KeyInputs, TestsInputs, sha256_hex,
};
use crate::harness_meta::{Crate, cargo_config, file_settings, key_env, parse_metadata};
use crate::harness_preflight::{check_deps_inside, dep_paths, linker_preflight};
use crate::lock::path_escape;
use crate::ratchet::parse_git_diff_raw;
use crate::recover::recover_stale;
use crate::state::{InProgress, LANDS_FILE, ResultKind, State, read_records};

#[test]
fn path_escape_matches_go_url_path_escape() {
    assert_eq!(path_escape("lane/core/feat"), "lane%2Fcore%2Ffeat");
    assert_eq!(path_escape("lane/core/x"), "lane%2Fcore%2Fx");
    assert_eq!(path_escape("topic,a"), "topic%2Ca");
    assert_eq!(path_escape("feat/a+b:c"), "feat%2Fa+b:c");
    assert_eq!(
        path_escape("a;b=c&d$e@f!g'h(i)j*k~l-m_n.o"),
        "a%3Bb=c&d$e@f%21g%27h%28i%29j%2Ak~l-m_n.o"
    );
    assert_eq!(path_escape("simple-1.0_ok"), "simple-1.0_ok");

    let s = State {
        dir: PathBuf::from("/tmp/state"),
    };
    assert_eq!(
        s.branch_lock("refs/heads/topic,a"),
        PathBuf::from("/tmp/state/branch-locks/topic%2Ca.lock")
    );
}

#[test]
fn parse_git_diff_raw_handles_regular_and_delete() {
    let raw = ":100644 100644 abcdef0000000000000000000000000000000000 1234560000000000000000000000000000000000 M\0core/lib.rs\0:100644 000000 abcdef0000000000000000000000000000000000 0000000000000000000000000000000000000000 D\0old.go\0";
    let entries = parse_git_diff_raw(raw).expect("parse");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path, "core/lib.rs");
    assert!(entries[0].old_regular && entries[0].new_regular);
    assert_eq!(entries[1].path, "old.go");
    assert!(entries[1].old_regular && !entries[1].new_regular);
}

#[test]
fn file_settings_filters_and_refuses_target_and_include() {
    let text = r#"
# comment
[alias]
b = "build"

[build]
jobs = 4
rustc-wrapper = "sccache" # caching wrapper ignored
rustflags = ["-D", "warnings"]

[env]
SCCACHE_DIR = "/tmp/sc"
MY_FLAG = "1"
"#;
    let lines = file_settings(text).expect("settings");
    assert_eq!(
        lines,
        vec![
            "build: rustflags = [\"-D\", \"warnings\"]",
            "env: MY_FLAG = \"1\"",
        ]
    );

    assert!(file_settings("[build]\ntarget = \"aarch64-apple-darwin\"\n").is_err());
    assert!(file_settings("include = [\"other.toml\"]\n").is_err());
}

#[test]
fn cargo_config_collapses_identical_adjacent_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let f1 = dir.path().join("c1.toml");
    let f2 = dir.path().join("c2.toml");
    let content = "[build]\nrustflags = [\"-C\", \"link-arg=-fuse-ld=mold\"]\n";
    fs::write(&f1, content).expect("w1");
    fs::write(&f2, content).expect("w2");
    let lines = cargo_config(&[f1, f2]).expect("config");
    assert_eq!(lines.len(), 1);
}

#[test]
fn key_env_filters_output_affecting_vars_only() {
    let environ = vec![
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        ("CARGO_BUILD_JOBS".to_owned(), "8".to_owned()),
        ("CARGO_TARGET_DIR".to_owned(), "/tmp/t".to_owned()),
        ("RUSTC_WRAPPER".to_owned(), "sccache".to_owned()),
        ("RUSTFLAGS".to_owned(), "-D warnings".to_owned()),
        ("CC_x86_64_unknown_linux_gnu".to_owned(), "clang".to_owned()),
        ("RUSTC_WORKSPACE_WRAPPER".to_owned(), "mywrap".to_owned()),
    ];
    let got = key_env(&environ);
    assert_eq!(
        got,
        vec![
            "CC_x86_64_unknown_linux_gnu=clang",
            "RUSTC_WORKSPACE_WRAPPER=mywrap",
            "RUSTFLAGS=-D warnings",
        ]
    );
}

#[test]
fn harness_key_and_tests_key_are_deterministic_and_profile_sensitive() {
    let mut in1 = KeyInputs {
        profile: GATES_PROFILE.to_owned(),
        spec: HarnessSpec::default(),
        crates: vec!["swd daemon/swd/Cargo.toml abc".to_owned()],
        files: vec!["Cargo.lock def".to_owned()],
        config: vec![],
        toolchain: "rustc 1.100.0\ncargo 1.100.0".to_owned(),
        env: vec![],
    };
    let k1 = in1.key();
    let k1_again = in1.key();
    assert_eq!(k1.hex, k1_again.hex);
    assert_eq!(k1.hex.len(), 64);

    in1.profile = DEV_PROFILE.to_owned();
    let k2 = in1.key();
    assert_ne!(k1.hex, k2.hex);

    let t1 = TestsInputs {
        binary: k1.hex.clone(),
        spec: HarnessSpec::default(),
        crates: vec!["swd daemon/swd tree1".to_owned()],
        groups: vec!["daemon tree2".to_owned()],
    }
    .key();
    assert_eq!(t1.hex.len(), 64);
    assert!(t1.text.contains(&k1.hex));
}

#[test]
fn dep_paths_parses_escaped_spaces() {
    let text = "/target/debug/bin: /src/a.rs /src/my\\ file.rs /src/b.rs\n/src/a.rs:\n";
    let deps = dep_paths(text);
    assert_eq!(deps, vec!["/src/a.rs", "/src/my file.rs", "/src/b.rs"]);
}

#[test]
fn check_deps_inside_accepts_tracked_closure_and_rejects_tests_folder() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let target = root.join("target");
    let src_dir = root.join("daemon/swd/src");
    let tests_dir = root.join("daemon/swd/tests");
    fs::create_dir_all(&target).expect("target");
    fs::create_dir_all(&src_dir).expect("src");
    fs::create_dir_all(&tests_dir).expect("tests");
    let good = src_dir.join("main.rs");
    let bad = tests_dir.join("fixture.rs");
    fs::write(&good, "fn main() {}\n").expect("good");
    fs::write(&bad, "// test\n").expect("bad");

    let closure = vec![Crate {
        name: "swd".to_owned(),
        dir: "daemon/swd".to_owned(),
        deps: vec![],
        dev_deps: vec![],
    }];
    let tracked: BTreeSet<String> = [
        "daemon/swd/src/main.rs".to_owned(),
        "daemon/swd/tests/fixture.rs".to_owned(),
    ]
    .into_iter()
    .collect();

    let dep_good = target.join("good.d");
    fs::write(
        &dep_good,
        format!("{}: {}\n", target.join("bin").display(), good.display()),
    )
    .expect("dep_good");
    assert!(check_deps_inside(&dep_good, root, &target, &[], &closure, &tracked).is_ok());

    let dep_bad = target.join("bad.d");
    fs::write(
        &dep_bad,
        format!("{}: {}\n", target.join("bin").display(), bad.display()),
    )
    .expect("dep_bad");
    let err = check_deps_inside(&dep_bad, root, &target, &[], &closure, &tracked)
        .expect_err("tests folder");
    assert!(err.to_string().contains("daemon/swd/tests/fixture.rs"));
}

#[test]
fn check_tool_present_on_main_detects_rust_and_legacy_go_tools() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let run_git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .current_dir(root)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("git");
        assert!(status.success(), "git {args:?} failed");
    };

    run_git(&["init", "-q", "-b", "main"]);
    fs::create_dir_all(root.join("tools/crates/lane")).expect("lane dir");
    fs::create_dir_all(root.join("tools/crates/register")).expect("register dir");
    fs::create_dir_all(root.join("tools/cmd/sw-land")).expect("legacy go dir");
    fs::write(
        root.join("tools/crates/lane/Cargo.toml"),
        "[package]\nname = \"sw-lane\"\n",
    )
    .expect("lane Cargo.toml");
    fs::write(
        root.join("tools/crates/register/Cargo.toml"),
        "[package]\nname = \"sw-register\"\n",
    )
    .expect("register Cargo.toml");
    fs::write(
        root.join("tools/cmd/sw-land/main.go"),
        "package main\nfunc main() {}\n",
    )
    .expect("legacy main.go");
    run_git(&["add", "-A"]);
    run_git(&["commit", "-q", "-m", "chore: seed tools"]);

    assert!(crate::git::check_tool_present_on_main(root, "sw-lane"));
    assert!(crate::git::check_tool_present_on_main(root, "sw-register"));
    assert!(crate::git::check_tool_present_on_main(root, "sw-land"));
    assert!(!crate::git::check_tool_present_on_main(root, "sw-missing"));
}

#[test]
fn parse_metadata_extracts_path_deps_and_dev_deps() {
    let root = PathBuf::from("/repo");
    let json = r#"{
        "target_directory": "/repo/target",
        "packages": [
            {
                "name": "swd",
                "manifest_path": "/repo/daemon/swd/Cargo.toml",
                "dependencies": [
                    {"name": "sw-kernel", "kind": null, "path": "/repo/core/kernel"},
                    {"name": "sw-harness", "kind": "dev", "path": "/repo/testing/harness"},
                    {"name": "serde", "kind": null, "path": ""}
                ]
            }
        ]
    }"#;
    let (crates, target) = parse_metadata(&root, json.as_bytes()).expect("meta");
    assert_eq!(target, "/repo/target");
    assert_eq!(crates.len(), 1);
    assert_eq!(crates[0].dir, "daemon/swd");
    assert_eq!(crates[0].deps, vec!["sw-kernel"]);
    assert_eq!(crates[0].dev_deps, vec!["sw-harness"]);
}

#[test]
fn linker_preflight_ignores_absent_config() {
    let tmp = tempfile::tempdir().expect("tempdir");
    assert!(linker_preflight(tmp.path()).is_ok());
}

#[test]
fn harness_cache_ensure_verify_prune_and_pass_records() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache = HarnessCache {
        root: tmp.path().to_path_buf(),
        keep: 2,
    };
    let make_key = |seed: &str| {
        KeyInputs {
            profile: GATES_PROFILE.to_owned(),
            spec: HarnessSpec::default(),
            crates: vec![seed.to_owned()],
            files: vec![],
            config: vec![],
            toolchain: "rustc".to_owned(),
            env: vec![],
        }
        .key()
    };

    let mut out = Vec::new();
    let k1 = make_key("one");
    let (dir1, built1) = cache
        .ensure(
            &k1,
            &mut out,
            None,
            |_| {},
            |dir, _| {
                let mut files = BTreeMap::new();
                for bin in k1.binaries() {
                    let p = dir.join(&bin.dest);
                    if let Some(parent) = p.parent() {
                        fs::create_dir_all(parent).expect("mkdir");
                    }
                    let data = b"#!/bin/sh\necho ok\n";
                    fs::write(&p, data).expect("write");
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod");
                    }
                    files.insert(bin.dest, sha256_hex(data));
                }
                Ok(("test".to_owned(), files))
            },
        )
        .expect("ensure k1");
    assert!(built1);
    assert!(dir1.join("key.json").exists());
    assert!(cache.verify(&k1.hex).is_ok());
    assert!(cache.lookup(&k1.hex).is_some());

    // Tamper with binary -> verify fails and lookup returns None.
    let tampered = dir1.join("gates/swd");
    fs::write(&tampered, b"corrupted").expect("tamper");
    assert!(cache.verify(&k1.hex).is_err());
    assert!(cache.lookup(&k1.hex).is_none());

    // Pass recording round-trip.
    let tests_key = TestsInputs {
        binary: k1.hex.clone(),
        spec: HarnessSpec::default(),
        crates: vec![],
        groups: vec![],
    }
    .key();
    let keys = crate::harness_key::HarnessKeys {
        binary: k1,
        tests: tests_key,
        tree: String::new(),
    };
    assert!(!cache.passed(&keys));
    cache
        .record_pass(&keys, "test", &mut out)
        .expect("record_pass");
    assert!(cache.passed(&keys));
}

#[test]
fn recover_stale_handles_missing_worktree_and_records_recovered() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let s = State {
        dir: tmp.path().to_path_buf(),
    };
    let missing_wt = tmp.path().join("gone");
    let ts: Timestamp = "2026-12-10T00:00:00Z".parse().expect("ts");
    s.write_in_progress(&InProgress {
        branch: "lane/core/gone".to_owned(),
        worktree: missing_wt.to_string_lossy().into_owned(),
        orig: "0".repeat(40),
        head: "1".repeat(40),
        pid: 999_999,
        group: 0,
        started: ts,
    })
    .expect("write in progress");

    let mut out = Vec::new();
    recover_stale(&s, "other", &mut out).expect("recover");
    assert!(s.read_in_progress().expect("read").is_none());

    let mut warn = Vec::new();
    let recs = read_records(&s.path(LANDS_FILE), &mut warn).expect("records");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].result, ResultKind::Recovered);
    assert!(!recs[0].unrestored);
    assert_eq!(recs[0].lane, "core");
}

#[test]
fn read_records_parses_go_null_commits_and_empty_tiers() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join(LANDS_FILE);
    let go_lines = concat!(
        r#"{"at":"2026-12-10T00:00:00Z","branch":"lane/core/old","lane":"core","worktree":"/wt","orig":"","base":"","head":"","commits":null,"tier_asked":"","tier_run":"","checks":"","lock_wait_ms":0,"check_ms":0,"duration_ms":5,"result":"refused","detail":"dirty"}"#,
        "\n",
        r#"{"at":"2026-12-10T00:01:00Z","branch":"lane/core/mid","lane":"core","worktree":"/wt","orig":"","base":"","head":"","commits":null,"tier_asked":"smoke","tier_run":"","checks":"","lock_wait_ms":0,"check_ms":0,"duration_ms":9,"result":"interrupted","detail":"stopped"}"#,
        "\n"
    );
    fs::write(&path, go_lines).expect("write");

    let mut warn = Vec::new();
    let recs = read_records(&path, &mut warn).expect("read");
    assert!(
        warn.is_empty(),
        "unexpected warnings: {}",
        String::from_utf8_lossy(&warn)
    );
    assert_eq!(recs.len(), 2);
    assert!(recs[0].commits.is_empty());
    assert_eq!(recs[0].tier_asked, None);
    assert_eq!(recs[0].tier_run, None);
    assert_eq!(recs[0].result, ResultKind::Refused);
    assert!(recs[1].commits.is_empty());
    assert_eq!(recs[1].tier_asked, Some(crate::state::Tier::Smoke));
    assert_eq!(recs[1].tier_run, None);
    assert_eq!(recs[1].result, ResultKind::Interrupted);
}

#[cfg(unix)]
#[test]
fn spawn_hook_records_pgid_in_in_progress_json() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let s = State {
        dir: tmp.path().to_path_buf(),
    };
    let ts: Timestamp = "2026-12-10T00:00:00Z".parse().expect("ts");
    let snap = InProgress {
        branch: "lane/core/pgid".to_owned(),
        worktree: tmp.path().to_string_lossy().into_owned(),
        orig: "0".repeat(40),
        head: "1".repeat(40),
        pid: std::process::id(),
        group: 0,
        started: ts,
    };
    let mut out = Vec::new();
    s.with_spawn_pgid(true, snap, &mut out, |out| {
        crate::git::run_group(
            tmp.path(),
            out,
            "sh",
            &["-c".to_owned(), "printf ok".to_owned()],
            &BTreeMap::new(),
            &[],
            None,
        )
        .expect("run_group");
    });
    let saved = s.read_in_progress().expect("read").expect("some");
    assert!(
        saved.group > 1,
        "expected recorded pgid > 1, got {}",
        saved.group
    );
}

#[cfg(unix)]
#[test]
fn recover_stale_terminates_live_process_group_without_sh_kill() {
    use sw_tools_core::fs::group_alive;
    use sw_tools_core::process::{CommandSpec, build_command};

    let tmp = tempfile::tempdir().expect("tempdir");
    let s = State {
        dir: tmp.path().to_path_buf(),
    };
    let mut child = build_command(&CommandSpec::new("sleep").arg("60"))
        .spawn()
        .expect("spawn sleep");
    let pgid = i32::try_from(child.id()).expect("pgid fits i32");
    assert!(group_alive(pgid), "spawned group should be alive");

    let ts: Timestamp = "2026-12-10T00:00:00Z".parse().expect("ts");
    s.write_in_progress(&InProgress {
        branch: "lane/core/stale-pgid".to_owned(),
        worktree: tmp.path().join("gone").to_string_lossy().into_owned(),
        orig: "0".repeat(40),
        head: "1".repeat(40),
        pid: 999_999,
        group: child.id(),
        started: ts,
    })
    .expect("write in progress");

    let mut out = Vec::new();
    recover_stale(&s, "other", &mut out).expect("recover");
    let _ = child.wait();
    assert!(!group_alive(pgid), "group should be dead after recovery");

    let mut warn = Vec::new();
    let recs = read_records(&s.path(LANDS_FILE), &mut warn).expect("records");
    assert_eq!(recs.len(), 1);
    assert!(
        recs[0].detail.contains("ended process group"),
        "detail={}",
        recs[0].detail
    );
}
