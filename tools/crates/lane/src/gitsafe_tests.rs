use std::fs;
use std::path::Path;

use sw_tools_core::process::{CommandSpec, run_captured};

use crate::gitsafe::{primary_hooks, unsafe_config};

fn git_in(dir: &Path, args: &[&str]) {
    let out = run_captured(
        &CommandSpec::new("git")
            .cwd(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .args(args.iter().copied()),
    )
    .expect("spawn git");
    assert!(out.success, "git {:?}: {}", args, out.stderr_trimmed());
}

#[test]
fn primary_hooks_points_to_tools_git_hooks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let common = tmp.path().join("repo").join(".git");
    let got = primary_hooks(&common);
    let want = tmp
        .path()
        .join("repo")
        .join("tools")
        .join("scripts")
        .join("git-hooks");
    assert_eq!(got, want);
}

#[test]
fn unsafe_config_allows_primary_and_relative_hooks_path() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    git_in(dir, &["init", "-q", "-b", "main"]);
    fs::write(dir.join("README.md"), "ok\n").expect("write");
    git_in(dir, &["add", "-A"]);
    git_in(dir, &["commit", "-q", "-m", "init"]);

    let hooks = primary_hooks(&dir.join(".git"));
    git_in(dir, &["config", "core.hooksPath", &hooks.to_string_lossy()]);
    assert!(unsafe_config(dir, &hooks).expect("check").is_empty());

    git_in(
        dir,
        &["config", "core.hooksPath", "tools/scripts/git-hooks"],
    );
    assert!(unsafe_config(dir, &hooks).expect("check").is_empty());

    let evil_tmp = tempfile::tempdir().expect("evil");
    let evil_path = evil_tmp
        .path()
        .join("evil-hooks")
        .to_string_lossy()
        .into_owned();
    for evil in [
        evil_path.as_str(),
        "../tools/scripts/git-hooks",
        "cli/scripts/git-hooks",
        "/tmp/other-hooks",
    ] {
        git_in(dir, &["config", "core.hooksPath", evil]);
        let bad = unsafe_config(dir, &hooks).expect("check");
        assert!(
            !bad.is_empty() && bad[0].contains("core.hookspath"),
            "evil={evil:?}, bad={bad:?}"
        );
    }
}
