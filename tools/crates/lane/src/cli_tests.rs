use std::fs;
use std::path::Path;

use sw_tools_core::process::{CommandSpec, run_captured};

use crate::cli::run_cli_with_env;

fn run_args(args: &[&str]) -> (i32, String, String) {
    let argv: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_with_env(&argv, &|_| String::new(), &mut out, &mut err);
    (
        code,
        String::from_utf8(out).expect("utf8"),
        String::from_utf8(err).expect("utf8"),
    )
}

fn git_in(dir: &Path, args: &[&str]) -> String {
    let out = run_captured(
        &CommandSpec::new("git")
            .cwd(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .args(args.iter().copied()),
    )
    .expect("spawn git");
    assert!(out.success, "git {:?}: {}", args, out.stderr_trimmed());
    String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_owned()
}

#[test]
fn show_prints_each_owner() {
    let (code, stdout, stderr) = run_args(&[
        "show",
        "core/kernel/src/lib.rs",
        "tools/internal/lane/lanes.toml",
        "Cargo.lock",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let normalized = stdout.split_whitespace().collect::<Vec<_>>().join("  ");
    for want in [
        "core/kernel/src/lib.rs  core",
        "tools/internal/lane/lanes.toml  orchestrator",
        "Cargo.lock  shared",
    ] {
        assert!(normalized.contains(want), "missing {want:?} in:\n{stdout}");
    }
}

#[test]
fn check_json_prints_refused_paths_alone() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    git_in(dir, &["init", "-q", "-b", "main"]);
    fs::write(dir.join("README.md"), "README.md\n").expect("write");
    git_in(dir, &["add", "-A"]);
    git_in(dir, &["commit", "-q", "-m", "first"]);
    let base = git_in(dir, &["rev-parse", "HEAD"]);
    fs::create_dir_all(dir.join("core/kernel/src")).expect("mkdir");
    fs::create_dir_all(dir.join("clients/core/src")).expect("mkdir");
    fs::write(dir.join("core/kernel/src/lib.rs"), "x\n").expect("write");
    fs::write(dir.join("clients/core/src/x.rs"), "x\n").expect("write");
    git_in(dir, &["add", "-A"]);
    git_in(dir, &["commit", "-q", "-m", "second"]);

    let (code, stdout, stderr) = run_args(&[
        "check",
        "-C",
        &dir.to_string_lossy(),
        "--range",
        &format!("{base}..HEAD"),
        "--lane",
        "interfaces",
        "--json",
    ]);
    let val: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(code, 1);
    assert_eq!(val["passed"], false);
    assert_eq!(val["lane"], "interfaces");
    assert_eq!(
        val["refused"],
        serde_json::json!(["core/kernel/src/lib.rs"])
    );
    assert!(stderr.contains("may not change these paths"));
}

#[test]
fn usage_errors_return_exit_2() {
    let cases: &[&[&str]] = &[
        &[],
        &["show"],
        &["check", "extra"],
        &["other"],
        &["check", "--range", "main..HEAD"],
        &["check", "--lane", "core"],
        &["check", "--exception", "core/"],
        &["skip", "--lane", "core"],
    ];
    for args in cases {
        let (code, _, _) = run_args(args);
        assert_eq!(code, 2, "args={args:?}");
    }
}
