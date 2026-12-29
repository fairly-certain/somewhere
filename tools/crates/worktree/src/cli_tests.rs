//! CLI tests ported from `tools/cmd/sw-worktree/main_test.go`.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cli::run_with_env;
use crate::flags::size;
use crate::list::Row;
use crate::worktree::{Env, GIB};
use crate::worktree_tests::{fixed_now, run_cmd};

#[test]
fn usage_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = Env::minimal(dir.path());
    let now = fixed_now();
    let cases: &[&[&str]] = &[
        &[],
        &["frobnicate"],
        &["add", "--colour", "red"],
        &["add", "--lane", "core", "--name", "k5", "extra"],
        &["remove"],
        &["remove", "a", "b"],
        &["list", "x"],
        &["prune", "--dry-run", "x"],
        &["prune", "--legacy"],
        &["prune", "--older-than", "7"],
        &["prune", "--incremental-days", "4000"],
        &["prune", "--primary-target-budget-gb", "2000000"],
        &["prune", "--total-target-budget-gb", "2000000"],
        &["prune", "--go-cache-budget-gb", "-1"],
        &["prune", "--go-mod-cache-budget-gb", "-1"],
    ];
    for args in cases {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let err = run_with_env(&argv, &env, now, &mut Vec::new(), &mut Vec::new())
            .expect_err(&format!("expected usage error for {args:?}"));
        assert!(
            err.to_string().contains("usage:"),
            "args {args:?}: got {err}"
        );
    }
}

#[test]
fn size_formatting() {
    for (n, want) in [
        (0, "0 B"),
        (1023, "1023 B"),
        (1024, "1.0 KiB"),
        (3i64 << 29, "1.5 GiB"),
        (5i64 << 40, "5.0 TiB"),
    ] {
        assert_eq!(size(n), want, "size({n})");
    }
}

fn s(args: &[&str]) -> Vec<String> {
    args.iter().map(|x| (*x).to_owned()).collect()
}

#[test]
fn cli_cycle() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(tmp.path()).expect("canonicalize");
    let primary = root.join("repo");
    run_cmd(
        &root,
        "git",
        &["init", "-q", "-b", "main", primary.to_str().expect("str")],
    );
    run_cmd(&primary, "git", &["config", "user.name", "t"]);
    run_cmd(&primary, "git", &["config", "user.email", "t@example.com"]);
    fs::write(primary.join(".gitignore"), ".claude/\n").expect("gitignore");
    run_cmd(&primary, "git", &["add", ".gitignore"]);
    run_cmd(&primary, "git", &["commit", "-q", "-m", "one"]);

    let free = Arc::new(AtomicU64::new(100 * GIB));
    let free_c = Arc::clone(&free);
    let mut env = Env::minimal(&primary);
    env.cache_root = root.join("cache");
    env.free_bytes = Some(Arc::new(move |_| Ok(free_c.load(Ordering::Relaxed))));
    let now = fixed_now();

    let mut out = Vec::new();
    let err = run_with_env(
        &s(&["add", "--lane", "core", "--name", "k5"]),
        &env,
        now,
        &mut out,
        &mut Vec::new(),
    )
    .expect_err("full disk");
    assert!(err.to_string().contains("floor of 150 GiB"));

    out.clear();
    run_with_env(
        &s(&[
            "add",
            "--lane",
            "core",
            "--name",
            "k5",
            "--min-free-gb",
            "50",
        ]),
        &env,
        now,
        &mut out,
        &mut Vec::new(),
    )
    .expect("add");
    let path = primary.join(".claude").join("worktrees").join("core-k5");
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains(&format!("path:   {}", path.display())));
    assert!(text.contains("branch: lane/core/k5"));
    assert!(text.contains("sccache: not set up for this user"));

    out.clear();
    run_with_env(&s(&["list"]), &env, now, &mut out, &mut Vec::new()).expect("list");
    let list_text = String::from_utf8_lossy(&out);
    let lines: Vec<&str> = list_text.trim().lines().collect();
    assert_eq!(lines.len(), 3, "list:\n{list_text}");
    assert!(lines[1].starts_with("(primary)"));
    assert!(lines[2].contains("lane/core/k5  core"));

    out.clear();
    run_with_env(
        &s(&["list", "--json"]),
        &env,
        now,
        &mut out,
        &mut Vec::new(),
    )
    .expect("list --json");
    let rows: Vec<Row> = serde_json::from_slice(&out).expect("parse json");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].lane, "core");

    out.clear();
    run_with_env(
        &s(&["remove", "core-k5"]),
        &env,
        now,
        &mut out,
        &mut Vec::new(),
    )
    .expect("remove");
    assert!(
        String::from_utf8_lossy(&out).contains(&format!("deleted worktree {}", path.display()))
    );

    out.clear();
    run_with_env(
        &s(&["prune", "--dry-run"]),
        &env,
        now,
        &mut out,
        &mut Vec::new(),
    )
    .expect("prune");
    assert!(String::from_utf8_lossy(&out).contains("would remove 0 entries"));

    // Fake Go and Docker caches.
    let gocache = root.join("gocache");
    fs::create_dir_all(&gocache).expect("mkdir gocache");
    fs::write(gocache.join("data"), vec![0u8; 1 << 20]).expect("write data");
    let ran = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let ran_go = Arc::clone(&ran);
    let gocache_str = gocache.display().to_string();
    env.go = Some(Arc::new(move |args| {
        ran_go
            .lock()
            .expect("lock")
            .push(format!("go {}", args.join(" ")));
        Ok(gocache_str.clone())
    }));
    let ran_docker = Arc::clone(&ran);
    env.docker = Some(Arc::new(move |args| {
        ran_docker
            .lock()
            .expect("lock")
            .push(format!("docker {}", args.join(" ")));
        Ok(format!("{}\nnamed\n", "a".repeat(64)))
    }));

    out.clear();
    run_with_env(
        &s(&[
            "prune",
            "--dry-run",
            "--go-cache-budget-gb",
            "0",
            "--go-mod-cache-budget-gb",
            "0",
            "--incremental-days",
            "0",
        ]),
        &env,
        now,
        &mut out,
        &mut Vec::new(),
    )
    .expect("prune docker");
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("would remove 1 anonymous Docker volumes that no container uses"));
    assert!(!text.contains("go build cache"));
    assert!(!text.contains("go module cache"));

    out.clear();
    run_with_env(
        &s(&["prune", "--dry-run", "--docker-volumes=false"]),
        &env,
        now,
        &mut out,
        &mut Vec::new(),
    )
    .expect("prune go");
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains(&format!(
        "go build cache {}: 0.0 GiB, under the budget of 15 GiB",
        gocache.display()
    )));
    assert!(text.contains(&format!(
        "go module cache {}: 0.0 GiB, under the budget of 15 GiB",
        gocache.display()
    )));
    assert!(!text.contains("Docker"));
    for cmd in ran.lock().expect("lock").iter() {
        assert!(
            !cmd.contains("prune") && !cmd.contains("clean"),
            "dry run ran {cmd}"
        );
    }
}

#[test]
fn add_remote_flag() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(tmp.path()).expect("canonicalize");
    let primary = root.join("repo");
    run_cmd(
        &root,
        "git",
        &["init", "-q", "-b", "main", primary.to_str().expect("str")],
    );
    run_cmd(&primary, "git", &["config", "user.name", "t"]);
    run_cmd(&primary, "git", &["config", "user.email", "t@example.com"]);
    fs::write(primary.join(".gitignore"), ".claude/\n").expect("gitignore");
    run_cmd(&primary, "git", &["add", ".gitignore"]);
    run_cmd(&primary, "git", &["commit", "-q", "-m", "one"]);

    let free = Arc::new(AtomicU64::new(150 * GIB));
    let free_c = Arc::clone(&free);
    let mut env = Env::minimal(&primary);
    env.cache_root = root.join("cache");
    env.free_bytes = Some(Arc::new(move |_| Ok(free_c.load(Ordering::Relaxed))));
    let now = fixed_now();

    let err = run_with_env(
        &s(&["add", "--lane", "core", "--name", "r1"]),
        &env,
        now,
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .expect_err("local 150 GiB");
    assert!(err.to_string().contains("floor of 150 GiB"));

    let mut out = Vec::new();
    run_with_env(
        &s(&["add", "--lane", "core", "--name", "r1", "--remote"]),
        &env,
        now,
        &mut out,
        &mut Vec::new(),
    )
    .expect("remote 150 GiB");
    assert!(
        String::from_utf8_lossy(&out)
            .contains("cargo:  remote sandbox builds (--remote; 0 GiB local target reserve)")
    );

    free.store(149 * GIB, Ordering::Relaxed);
    let err = run_with_env(
        &s(&["add", "--lane", "core", "--name", "r2", "--remote"]),
        &env,
        now,
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .expect_err("remote 149 GiB");
    assert!(err.to_string().contains("floor of 150 GiB"));

    free.store(155 * GIB, Ordering::Relaxed);
    let err = run_with_env(
        &s(&[
            "add",
            "--lane",
            "core",
            "--name",
            "r3",
            "--remote",
            "--reserve-gb",
            "10",
        ]),
        &env,
        now,
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .expect_err("remote reserve 10 at 155");
    assert!(err.to_string().contains("after 10 GiB"));

    free.store(160 * GIB, Ordering::Relaxed);
    out.clear();
    run_with_env(
        &s(&[
            "add",
            "--lane",
            "core",
            "--name",
            "r3",
            "--remote",
            "--reserve-gb",
            "10",
        ]),
        &env,
        now,
        &mut out,
        &mut Vec::new(),
    )
    .expect("remote reserve 10 at 160");
    let want_path = primary.join(".claude").join("worktrees").join("core-r3");
    assert!(String::from_utf8_lossy(&out).contains(&format!(
        "cargo:  the worktree builds into its own {}/target",
        want_path.display()
    )));
}
