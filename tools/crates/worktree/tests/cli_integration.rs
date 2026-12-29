//! Integration tests running the compiled `sw-worktree` binary for env-var isolation cases.

use std::fs;
use std::path::{Path, PathBuf};

use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, look_path, run_captured};
use sw_worktree::hook_key;

fn write_test_file(path: &Path, content: &str) {
    write_atomic(path, content.as_bytes(), 0o600, 0o700).expect("write test file");
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sw-worktree")
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let spec = CommandSpec::new("git")
        .cwd(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .args(args.iter().copied());
    let out = run_captured(&spec).expect("git");
    assert!(
        out.success,
        "git {}: exit {}: {}",
        args.join(" "),
        out.code,
        out.stderr_trimmed()
    );
    out.stdout_trimmed().expect("utf8")
}

fn write_cache_entries(cache: &Path, git_dir: &str) -> Vec<PathBuf> {
    let key = hook_key(git_dir);
    let mut paths = Vec::new();
    for name in [key.clone(), format!("{key}-cargo-target")] {
        let p = cache.join(&name).join("cli");
        fs::create_dir_all(&p).expect("mkdir");
        write_test_file(&p.join("file"), "cached");
        paths.push(cache.join(&name));
    }
    let owner = cache.join(format!("{key}.owner"));
    write_test_file(&owner, &format!("{git_dir}\n"));
    paths.push(owner);
    paths
}

#[test]
fn remove_ignores_git_dir_env() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(tmp.path()).expect("canonicalize");
    let primary = root.join("repo");
    let xdg_cache = root.join("cache");
    let cache = xdg_cache.join("somewhere").join("pre-commit");
    fs::create_dir_all(&cache).expect("mkdir cache");
    run_git(
        &root,
        &["init", "-q", "-b", "main", primary.to_str().expect("str")],
    );
    run_git(&primary, &["config", "user.name", "t"]);
    run_git(&primary, &["config", "user.email", "t@example.com"]);
    write_test_file(&primary.join(".gitignore"), ".claude/\n");
    run_git(&primary, &["add", ".gitignore"]);
    run_git(&primary, &["commit", "-q", "-m", "one"]);

    let add_out = run_captured(
        &CommandSpec::new(bin())
            .cwd(&primary)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("CARGO_HOME", root.join("cargo"))
            .args([
                "add",
                "--lane",
                "core",
                "--name",
                "k5",
                "--min-free-gb",
                "0",
                "--reserve-gb",
                "0",
            ]),
    )
    .expect("run add");
    assert!(add_out.success, "add failed: {}", add_out.stderr_trimmed());

    let wt = primary.join(".claude").join("worktrees").join("core-k5");
    let primary_gd = run_git(&primary, &["rev-parse", "--absolute-git-dir"]);
    let wt_gd = run_git(&wt, &["rev-parse", "--absolute-git-dir"]);
    let primary_entries = write_cache_entries(&cache, &primary_gd);
    let wt_entries = write_cache_entries(&cache, &wt_gd);

    let rm_out = run_captured(
        &CommandSpec::new(bin())
            .cwd(&primary)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("CARGO_HOME", root.join("cargo"))
            .env("GIT_DIR", primary.join(".git"))
            .args(["remove", "--force", "core-k5"]),
    )
    .expect("run remove");
    assert!(rm_out.success, "remove failed: {}", rm_out.stderr_trimmed());
    for p in &primary_entries {
        assert!(p.exists(), "primary cache removed: {}", p.display());
    }
    for p in &wt_entries {
        assert!(!p.exists(), "worktree cache survived: {}", p.display());
    }
}

#[test]
fn add_host_bun_install_variants() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(tmp.path()).expect("canonicalize");
    let (primary, _cache) = setup_repo_with_bunlock(&root);
    let xdg_cache = root.join("cache");
    let orig_path = std::env::var("PATH").unwrap_or_default();

    // 1. Fake bun succeeds.
    let bin_ok = root.join("fake-bun-ok");
    fs::create_dir_all(&bin_ok).expect("mkdir");
    let log_file = root.join("bun.log");
    let script = format!(
        "#!/usr/bin/env bash\nprintf '%s|%s\\n' \"$PWD\" \"$*\" >'{}'\n",
        log_file.display()
    );
    write_exec(&bin_ok.join("bun"), &script);
    let out = run_captured(
        &CommandSpec::new(bin())
            .cwd(&primary)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("CARGO_HOME", root.join("cargo"))
            .env("PATH", format!("{}:{orig_path}", bin_ok.display()))
            .args([
                "add",
                "--lane",
                "checks",
                "--name",
                "bun-ok",
                "--min-free-gb",
                "0",
                "--reserve-gb",
                "0",
            ]),
    )
    .expect("add bun-ok");
    assert!(out.success, "add bun-ok: {}", out.stderr_trimmed());
    let wt_ok = primary
        .join(".claude")
        .join("worktrees")
        .join("checks-bun-ok");
    let log = fs::read_to_string(&log_file).expect("bun log");
    assert_eq!(
        log.trim(),
        format!("{}|install --frozen-lockfile --offline", wt_ok.display())
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("bun: populated node_modules offline"));

    // 2. Fake bun fails (offline cache miss) -> does not fail add.
    let bin_fail = root.join("fake-bun-fail");
    fs::create_dir_all(&bin_fail).expect("mkdir");
    write_exec(
        &bin_fail.join("bun"),
        "#!/usr/bin/env bash\necho 'offline cache miss' >&2\nexit 1\n",
    );
    let out = run_captured(
        &CommandSpec::new(bin())
            .cwd(&primary)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("CARGO_HOME", root.join("cargo"))
            .env("PATH", format!("{}:{orig_path}", bin_fail.display()))
            .args([
                "add",
                "--lane",
                "checks",
                "--name",
                "bun-miss",
                "--min-free-gb",
                "0",
                "--reserve-gb",
                "0",
            ]),
    )
    .expect("add bun-miss");
    assert!(out.success, "add bun-miss: {}", out.stderr_trimmed());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("bun: offline bun install skipped"));
    assert!(stdout.contains("offline cache miss"));

    // 3. No bun on PATH -> skips cleanly.
    let git_path = look_path("git").expect("git on PATH");
    let no_bun = root.join("no-bun");
    fs::create_dir_all(&no_bun).expect("mkdir");
    std::os::unix::fs::symlink(git_path, no_bun.join("git")).expect("symlink git");
    let out = run_captured(
        &CommandSpec::new(bin())
            .cwd(&primary)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("CARGO_HOME", root.join("cargo"))
            .env("PATH", &no_bun)
            .args([
                "add",
                "--lane",
                "checks",
                "--name",
                "bun-absent",
                "--min-free-gb",
                "0",
                "--reserve-gb",
                "0",
            ]),
    )
    .expect("add bun-absent");
    assert!(out.success, "add bun-absent: {}", out.stderr_trimmed());
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("bun: not on PATH; skipping offline bun install")
    );
}

fn setup_repo_with_bunlock(root: &Path) -> (PathBuf, PathBuf) {
    let primary = root.join("repo");
    let cache = root.join("cache").join("somewhere").join("pre-commit");
    fs::create_dir_all(&cache).expect("mkdir cache");
    run_git(
        root,
        &["init", "-q", "-b", "main", primary.to_str().expect("str")],
    );
    run_git(&primary, &["config", "user.name", "t"]);
    run_git(&primary, &["config", "user.email", "t@example.com"]);
    write_test_file(&primary.join(".gitignore"), ".claude/\n");
    write_test_file(&primary.join("bun.lock"), "{}");
    run_git(&primary, &["add", ".gitignore", "bun.lock"]);
    run_git(&primary, &["commit", "-q", "-m", "one"]);
    (primary, cache)
}

fn write_exec(path: &Path, content: &str) {
    write_atomic(path, content.as_bytes(), 0o700, 0o700).expect("write script");
}

#[test]
fn sccache_check_exits_one_when_unset() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(tmp.path()).expect("canonicalize");
    let (primary, _cache) = setup_repo_with_bunlock(&root);
    let out = run_captured(
        &CommandSpec::new(bin())
            .cwd(&primary)
            .env("CARGO_HOME", root.join("empty-cargo"))
            .arg("sccache-check"),
    )
    .expect("run sccache-check");
    assert_eq!(out.code, 1);
    assert!(String::from_utf8_lossy(&out.stdout).contains("sccache: not set up:"));
    assert!(
        out.stderr_trimmed()
            .contains("sccache is not the usable rustc wrapper of every build")
    );
}
