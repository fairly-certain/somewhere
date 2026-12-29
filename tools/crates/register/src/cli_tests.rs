use std::fs;

use crate::cli::run_cli;

fn run_args(args: &[&str]) -> (Result<i32, crate::RegisterError>, String, String) {
    let argv: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let res = run_cli(&argv, &mut out, &mut err);
    (
        res,
        String::from_utf8(out).expect("utf8"),
        String::from_utf8(err).expect("utf8"),
    )
}

#[test]
fn before_migration_each_command_is_noop() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    fs::write(root.join("findings.md"), "# Findings\n").expect("write");
    for cmd in ["generate", "check", "lint"] {
        let (res, out, _) = run_args(&[cmd, "--root", &root.to_string_lossy()]);
        assert_eq!(res.expect("ok"), 0, "{cmd}");
        assert_eq!(out.matches('\n').count(), 1, "{cmd}: {out:?}");
        assert!(out.contains("not migrated yet"), "{cmd}: {out:?}");
    }
    let (res, _, err) = run_args(&["retire"]);
    assert_eq!(res.expect("usage"), 2);
    assert!(err.contains("usage:"));
}

#[test]
fn migrate_names_row_then_prepare_repairs_it() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    fs::write(
        root.join("findings.md"),
        "# F\n\n## A\n\n| ID | Finding | Source | Affects | State |\n| --- | --- | --- | --- | --- |\n| F2 | b | c | d | open |\n| F1 | a | c | d | open |\n",
    )
    .expect("write");
    fs::write(
        root.join("implementation-log.md"),
        "# L\n\n| Date | Slice | Host | Brief | Outcome | Commit | Not verified |\n| --- | --- | --- | --- | --- | --- | --- |\n| 2026-11-17 | K4 | Linux | Brief | Done |\n",
    )
    .expect("write");
    let root_s = root.to_string_lossy().into_owned();
    let (res, _, _) = run_args(&["migrate", "--root", &root_s]);
    let msg = res.unwrap_err().to_string();
    assert!(msg.contains("line 8 (F1): out of numeric order"), "{msg}");
    assert!(msg.contains("line 5 (2026-11-17, K4): 5 cells"), "{msg}");

    let (res, out, _) = run_args(&["migrate", "--prepare", "--root", &root_s]);
    assert_eq!(res.expect("prepare"), 0);
    assert!(out.contains("prepared, 2 changes"), "{out}");

    for cmd in ["migrate", "check", "generate"] {
        let (res, out, _) = run_args(&[cmd, "--root", &root_s]);
        assert_eq!(res.expect(cmd), 0, "{cmd}: {out}");
    }
    fs::write(root.join("findings.md"), "# F\n").expect("stale");
    let (res, out, _) = run_args(&["check", "--root", &root_s]);
    assert_eq!(res.expect("stale check"), 1);
    assert!(out.contains("findings.md is stale"), "{out}");
}
