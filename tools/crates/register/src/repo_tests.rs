use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sw_tools_core::process::{CommandSpec, run_captured};

use crate::allocate::{COUNTER_FILE, new_finding, new_finding_with_timeout, new_log};
use crate::git::EMPTY_TREE_SHA;
use crate::lint::{TRAILER, lint};
use crate::migrate::migrate;
use crate::register_tests::{SMALL_FINDINGS, SMALL_LOG, fixed_now, read_file, write_file};
use crate::types::{Entry, FINDINGS, LOG, finding_number, generate, stale, write_indexes};

pub(crate) const ENTRY_F6: &str = "# F6\n\n## Section\n\ndiagnosis\n\n## Finding\n\nSix\n\n## Source\n\nx\n\n## Affects\n\ny\n\n## State\n\nopen\n";

fn run_git(dir: &Path, args: &[&str]) -> String {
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
    assert!(
        out.success,
        "git {:?} failed: {}",
        args,
        out.stderr_trimmed()
    );
    String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_owned()
}

pub(crate) type GitRunner = Box<dyn Fn(&[&str]) -> String>;

pub(crate) fn migrated_repo() -> (tempfile::TempDir, PathBuf, PathBuf, GitRunner) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let top = tmp.path().to_path_buf();
    let root = top.join("reg");
    run_git(&top, &["init", "-q", "-b", "main"]);
    write_file(&root.join("findings.md"), SMALL_FINDINGS);
    write_file(&root.join("implementation-log.md"), SMALL_LOG);
    run_git(&top, &["add", "."]);
    run_git(&top, &["commit", "-q", "-m", "docs: the registers by hand"]);
    migrate(&root).expect("migrate");
    run_git(&top, &["add", "."]);
    run_git(&top, &["commit", "-q", "-m", "docs: migrate the registers"]);
    run_git(&top, &["checkout", "-q", "-b", "work"]);
    let top_clone = top.clone();
    let git = Box::new(move |args: &[&str]| run_git(&top_clone, args));
    (tmp, top, root, git)
}

pub(crate) fn want_problem(problems: &[String], want: &str) {
    assert!(
        problems.iter().any(|p| p.contains(want)),
        "no problem contains {want:?}: {problems:?}"
    );
}

#[test]
fn lint_checks_touched_entries() {
    let (_tmp, _top, root, git) = migrated_repo();
    assert!(lint(&root, "main").expect("lint").is_empty());

    let findings = root.join("findings");
    let log_dir = root.join("implementation-log");

    write_file(&findings.join("F6.md"), ENTRY_F6);
    write_file(
        &findings.join("F1.md"),
        &read_file(&findings.join("F1.md")).replace("open", "verify"),
    );
    fs::remove_file(findings.join("F2.md")).expect("rm");
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "docs: F6"]);
    assert!(lint(&root, "main").expect("good").is_empty());

    git(&["checkout", "-q", "main"]);
    write_file(
        &root.join("findings.md"),
        &read_file(&root.join("findings.md"))
            .replace("| F5 |", "| F11 | x | y | z | open |\n| F5 |"),
    );
    git(&["commit", "-q", "-am", "docs: a row with no file"]);
    git(&["checkout", "-q", "work"]);
    git(&["rebase", "-q", "main"]);
    let common = git(&["rev-parse", "--path-format=absolute", "--git-common-dir"]);
    write_file(
        &Path::new(&common).join("somewhere").join(COUNTER_FILE),
        "15\n",
    );

    write_file(&findings.join("F3.md"), &ENTRY_F6.replace("F6", "F3"));
    write_file(&findings.join("F11.md"), &ENTRY_F6.replace("F6", "F11"));
    write_file(&findings.join("F15.md"), &ENTRY_F6.replace("F6", "F15"));
    write_file(&findings.join("F7.md"), ENTRY_F6);
    write_file(
        &findings.join("F8.md"),
        &format!("{}\n## Owner\n\nme\n", ENTRY_F6.replace("F6", "F8")),
    );
    write_file(
        &findings.join("F9.md"),
        &ENTRY_F6
            .replace("F6", "F9")
            .replace("diagnosis", "nowhere")
            .replace("Six", "a | b"),
    );
    write_file(
        &findings.join("F10.md"),
        &ENTRY_F6.replace("F6", "F10").replace("\nopen\n", "\n"),
    );
    write_file(&findings.join("notes.txt"), "x");
    let mut log_text = BTreeMap::new();
    log_text.insert("Date".into(), "2026-11-17".into());
    log_text.insert("Slice".into(), "K4".into());
    let log_bytes = LOG.format_entry(&Entry {
        id: "2026-11-18-1432-k4".into(),
        text: log_text,
    });
    write_file(
        &log_dir.join("2026-11-18-1432-k4.md"),
        std::str::from_utf8(&log_bytes).expect("utf8"),
    );
    write_file(
        &findings.join("F13.md"),
        &ENTRY_F6
            .replace("F6", "F13")
            .replace("Six", "See [it](<a b.md>)"),
    );
    write_file(
        &findings.join("F14.md"),
        &ENTRY_F6
            .replace("F6", "F14")
            .replace("\nx\n", "\nSee [above](#isolation)\n"),
    );

    let p = lint(&root, "main").expect("lint problems");
    want_problem(&p, "findings/F11.md: F11 already exists on the base");
    want_problem(
        &p,
        "findings/F15.md: F15 was never allocated: the clone's counter is at F15",
    );
    want_problem(
        &p,
        "findings/F13.md: section \"Finding\" holds \"](<a b.md>)\"",
    );
    want_problem(
        &p,
        "findings/F14.md: section \"Source\" holds \"](#isolation)\"",
    );
    want_problem(
        &p,
        "findings/F7.md: the first line must be the heading \"# F7\"",
    );
    want_problem(&p, "findings/F8.md: unknown section \"Owner\"");
    want_problem(
        &p,
        "findings/F9.md: section \"nowhere\" is not one of the index's: isolation, diagnosis",
    );
    want_problem(&p, "findings/F9.md: section \"Finding\" holds a bare |");
    want_problem(&p, "findings/F10.md: section \"State\" is empty");
    want_problem(&p, "findings/notes.txt: not an entry");
    want_problem(
        &p,
        "2026-11-18-1432-k4.md: the name's date 2026-11-18 is not the entry's date \"2026-11-17\"",
    );
    want_problem(&p, "2026-11-18-1432-k4.md: section \"Brief\" is empty");
    assert_eq!(p.len(), 12, "{p:?}");
}

#[test]
fn lint_from_empty_tree() {
    let (_tmp, _top, root, git) = migrated_repo();
    assert!(lint(&root, EMPTY_TREE_SHA).expect("initial").is_empty());
    write_file(&root.join("findings/F1.md"), "broken heading\n");
    let idx = root.join("findings.md");
    write_file(&idx, &format!("{}hand edit\n", read_file(&idx)));
    git(&["commit", "-qam", "docs: change finding and index"]);
    let p = lint(&root, EMPTY_TREE_SHA).expect("lint");
    want_problem(&p, "findings/F1.md");
    want_problem(&p, "findings.md: changed by hand in");
}

#[test]
fn lint_refuses_hand_edited_index_and_allows_trailer_commit() {
    let (_tmp, _top, root, git) = migrated_repo();
    let idx = root.join("findings.md");
    write_file(&idx, &format!("{}\nA note.\n", read_file(&idx)));
    let p = lint(&root, "main").expect("dirty");
    want_problem(&p, "reg/findings.md: changed in the working tree");

    git(&["commit", "-q", "-am", "docs: a note in the index"]);
    let p = lint(&root, "main").expect("committed");
    want_problem(&p, "reg/findings.md: changed by hand in");
    assert_eq!(p.len(), 1);

    git(&[
        "commit",
        "-q",
        "--amend",
        "-m",
        &format!("docs: a note\n\n{TRAILER}"),
    ]);
    let p = lint(&root, "main").expect("bad trailer");
    want_problem(
        &p,
        "carries \"Sw-Generated: registers\", but its index is not what its entries generate",
    );

    git(&["reset", "-q", "--hard", "HEAD~1"]);
    write_file(&root.join("findings/F6.md"), ENTRY_F6);
    let generated = generate(&root).expect("gen");
    write_indexes(&root, &generated).expect("write");
    git(&["add", "-A"]);
    git(&[
        "commit",
        "-q",
        "-m",
        &format!("docs: F6 and index\n\n{TRAILER}"),
    ]);
    let p = lint(&root, "main").expect("mixed trailer");
    want_problem(
        &p,
        "but changes more than the two indexes: reg/findings/F6.md",
    );

    git(&["reset", "-q", "--hard", "HEAD~1"]);
    write_file(&root.join("findings/F6.md"), ENTRY_F6);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "docs: F6"]);
    let generated = generate(&root).expect("gen");
    write_indexes(&root, &generated).expect("write");
    git(&[
        "commit",
        "-q",
        "-am",
        &format!("docs: regenerate\n\n{TRAILER}"),
    ]);
    assert!(lint(&root, "main").expect("clean trailer").is_empty());
    assert!(lint(&root, "main~1").expect("before migration").is_empty());
}

#[test]
fn deleting_folder_does_not_turn_checks_off() {
    let (_tmp, _top, root, git) = migrated_repo();
    git(&["rm", "-q", "-r", "reg/findings"]);
    git(&["commit", "-q", "-m", "docs: no findings folder"]);
    for err in [
        generate(&root).unwrap_err(),
        stale(&root).unwrap_err(),
        lint(&root, "main").unwrap_err(),
    ] {
        assert!(
            err.to_string()
                .contains("findings.md says it is generated, but findings/ is missing")
        );
    }
}

#[test]
fn new_finding_in_two_worktrees_at_once() {
    let (_tmp, top, _root, git) = migrated_repo();
    git(&["checkout", "-q", "-b", "side"]);
    write_file(
        &top.join("reg/findings/F40.md"),
        &ENTRY_F6.replace("F6", "F40"),
    );
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "docs: F40"]);
    git(&["checkout", "-q", "work"]);

    let wt_tmp = tempfile::tempdir().expect("wt temp");
    let trees = [wt_tmp.path().join("a"), wt_tmp.path().join("b")];
    for (i, tree) in trees.iter().enumerate() {
        git(&[
            "worktree",
            "add",
            "-q",
            "-b",
            &format!("lane{i}"),
            &tree.to_string_lossy(),
            "main",
        ]);
    }

    let results: Vec<Result<(String, PathBuf), String>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let target = trees[i % 2].join("reg");
                s.spawn(move || new_finding(&target, "isolation").map_err(|e| e.to_string()))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect()
    });
    let mut nums = Vec::new();
    for (i, res) in results.into_iter().enumerate() {
        let (id, path) = res.expect("alloc");
        assert!(path.starts_with(&trees[i % 2]));
        nums.push(finding_number(&id));
    }
    nums.sort();
    assert_eq!(nums, vec![41, 42, 43, 44, 45, 46, 47, 48]);

    let common = git(&["rev-parse", "--path-format=absolute", "--git-common-dir"]);
    assert_eq!(
        read_file(&Path::new(&common).join("somewhere").join(COUNTER_FILE)).trim(),
        "49"
    );
}

#[test]
fn new_finding_sees_every_worktree_and_bounds_history_read() {
    let (_tmp, _top, _root, git) = migrated_repo();
    let wt_tmp = tempfile::tempdir().expect("wt temp");
    let trees = [wt_tmp.path().join("a"), wt_tmp.path().join("b")];
    for (i, tree) in trees.iter().enumerate() {
        git(&[
            "worktree",
            "add",
            "-q",
            "-b",
            &format!("lane{i}"),
            &tree.to_string_lossy(),
            "main",
        ]);
    }
    let (first, _) = new_finding(&trees[0].join("reg"), "isolation").expect("first");
    let common = git(&["rev-parse", "--path-format=absolute", "--git-common-dir"]);
    fs::remove_file(Path::new(&common).join("somewhere").join(COUNTER_FILE)).expect("rm counter");
    let (second, _) = new_finding(&trees[1].join("reg"), "isolation").expect("second");
    assert_eq!((first.as_str(), second.as_str()), ("F6", "F7"));

    let err = new_finding_with_timeout(&trees[1].join("reg"), "isolation", Duration::from_nanos(1))
        .unwrap_err()
        .to_string();
    assert!(err.contains("while holding"), "got {err}");
    assert!(!trees[1].join("reg/findings/F8.md").exists());
}

#[test]
fn new_log_names_by_time_and_checks_section() {
    let (_tmp, root) = crate::register_tests::small_registers();
    migrate(&root).expect("migrate");
    let (id, path) = new_log(&root, "K4", fixed_now()).expect("log 1");
    assert_eq!(id, "2026-11-17-1432-k4");
    let e = LOG
        .parse_entry(
            path.file_name().expect("fname").to_str().expect("str"),
            &fs::read(&path).expect("read"),
        )
        .expect("parse");
    assert_eq!(e.text.get("Date").map(String::as_str), Some("2026-11-17"));
    assert_eq!(e.text.get("Slice").map(String::as_str), Some("K4"));

    let (id2, _) = new_log(&root, "Something else", fixed_now()).expect("log 2");
    assert_eq!(id2, "2026-11-17-1433-something-else");
    assert!(new_log(&root, " ", fixed_now()).is_err());
    let err = new_finding(&root, "nowhere").unwrap_err().to_string();
    assert!(err.contains("the sections are isolation, diagnosis"));
    let _ = FINDINGS;
}
