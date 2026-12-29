//! Unit tests for `sw-worktree remove`.

use std::fs;

use crate::remove::remove;
use crate::worktree::{AddRequest, add, exists};
use crate::worktree_tests::{Fixture, all_exist, commit, git_dir_of, run_cmd};

#[test]
fn remove_dirty_unmerged_and_caches() {
    let f = Fixture::new();
    let env = f.env(&f.primary);
    let keep = add(
        &env,
        &AddRequest {
            lane: "core".into(),
            name: "keep".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("keep");
    let mut kept = f.cache_entries(&git_dir_of(&f.primary), false);
    kept.extend(f.cache_entries(&git_dir_of(&keep.path), false));

    let dirty = add(
        &env,
        &AddRequest {
            lane: "core".into(),
            name: "dirty".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("dirty");
    fs::write(dirty.path.join("scratch"), "").expect("scratch");
    let err = remove(&env, "core-dirty", false, &mut Vec::new()).expect_err("dirty remove");
    assert!(err.to_string().contains("uncommitted"));
    assert!(exists(&dirty.path));
    remove(&env, "core-dirty", true, &mut Vec::new()).expect("force dirty");
    assert!(!exists(&dirty.path));

    let unmerged = add(
        &env,
        &AddRequest {
            lane: "core".into(),
            name: "unmerged".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("unmerged");
    let tip = commit(&unmerged.path, "work");
    let gone = f.cache_entries(&git_dir_of(&unmerged.path), false);
    let err = remove(&env, "core-unmerged", false, &mut Vec::new()).expect_err("unmerged");
    assert!(err.to_string().contains("not in the local main"));

    let mut out = Vec::new();
    remove(&env, "core-unmerged", true, &mut out).expect("force unmerged");
    assert!(!exists(&unmerged.path));
    let said = String::from_utf8_lossy(&out);
    let i = said
        .find(&format!(
            "deleting worktree {} at tip {tip}",
            unmerged.path.display()
        ))
        .expect("deleting worktree");
    let j = said.find("deleted worktree").expect("deleted worktree");
    assert!(i < j);
    assert!(said.contains(&format!("deleting branch lane/core/unmerged at tip {tip}")));
    assert_eq!(
        run_cmd(
            &f.primary,
            "git",
            &["branch", "--list", "lane/core/unmerged"]
        ),
        ""
    );
    all_exist(&gone, false);
    all_exist(&kept, true);

    let merged = add(
        &env,
        &AddRequest {
            lane: "core".into(),
            name: "merged".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("merged");
    remove(&f.env(&keep.path), "core-merged", false, &mut Vec::new()).expect("remove merged");
    assert!(!exists(&merged.path));

    for bad in ["..", "../..", "core-none", "/tmp", ""] {
        assert!(remove(&env, bad, true, &mut Vec::new()).is_err());
    }
    assert!(exists(&f.primary.join(".git")));
    assert!(exists(&keep.path));
}

#[test]
fn remove_refuses_symlinks() {
    let f = Fixture::new();
    let outside = f.tmp.join("outside");
    run_cmd(
        &f.primary,
        "git",
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "outside",
            outside.to_str().expect("str"),
            "main",
        ],
    );
    let root = f.primary.join(".claude").join("worktrees");
    fs::create_dir_all(&root).expect("mkdir");
    std::os::unix::fs::symlink(&outside, root.join("evil")).expect("symlink");
    assert!(remove(&f.env(&f.primary), "evil", true, &mut Vec::new()).is_err());
    assert!(exists(&outside));
    assert!(!run_cmd(&f.primary, "git", &["branch", "--list", "outside"]).is_empty());

    fs::remove_dir_all(f.primary.join(".claude")).expect("rm .claude");
    fs::create_dir_all(f.primary.join(".claude")).expect("mkdir .claude");
    std::os::unix::fs::symlink(outside.parent().expect("parent"), &root).expect("symlink root");
    assert!(remove(&f.env(&f.primary), "outside", true, &mut Vec::new()).is_err());
    assert!(exists(&outside));
}

#[test]
fn remove_detached_and_main_vs_head_and_checked_out_elsewhere() {
    let f = Fixture::new();
    let path = f.primary.join(".claude").join("worktrees").join("detached");
    run_cmd(
        &f.primary,
        "git",
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            path.to_str().expect("str"),
            "main",
        ],
    );
    commit(&path, "lost");
    let err = remove(&f.env(&f.primary), "detached", false, &mut Vec::new())
        .expect_err("detached outside main");
    assert!(err.to_string().contains("not in the local main"));
    assert!(exists(&path));
    run_cmd(&path, "git", &["checkout", "-q", "--detach", "main"]);
    remove(&f.env(&f.primary), "detached", false, &mut Vec::new()).expect("detached in main");
    assert!(!exists(&path));

    let added = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "k5".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("k5");
    commit(&added.path, "work");
    run_cmd(&f.primary, "git", &["checkout", "-q", "-b", "elsewhere"]);
    run_cmd(
        &f.primary,
        "git",
        &["merge", "-q", "--ff-only", "lane/core/k5"],
    );
    let err = remove(&f.env(&f.primary), "core-k5", false, &mut Vec::new()).expect_err("only HEAD");
    assert!(err.to_string().contains("not in the local main"));

    let cached = f.cache_entries(&git_dir_of(&added.path), false);
    let other = f.tmp.join("other");
    run_cmd(
        &f.primary,
        "git",
        &[
            "worktree",
            "add",
            "-q",
            "-f",
            other.to_str().expect("str"),
            "lane/core/k5",
        ],
    );
    let err = remove(&f.env(&f.primary), "core-k5", true, &mut Vec::new()).expect_err("twice");
    assert!(err.to_string().contains("also checked out"));
    assert!(exists(&added.path));
    all_exist(&cached, true);
}

#[test]
fn remove_deletes_branch_main_holds_regardless_of_primary_head() {
    let f = Fixture::new();
    let added = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "k5".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("k5");
    commit(&added.path, "work");
    run_cmd(
        &f.primary,
        "git",
        &["merge", "-q", "--ff-only", "lane/core/k5"],
    );
    run_cmd(
        &f.primary,
        "git",
        &["checkout", "-q", "-b", "older", "main~2"],
    );
    remove(&f.env(&f.primary), "core-k5", false, &mut Vec::new()).expect("remove");
    assert!(!exists(&added.path));
    assert_eq!(
        run_cmd(&f.primary, "git", &["branch", "--list", "lane/core/k5"]),
        ""
    );
}

#[test]
fn remove_missing_folder_and_adopted_branch() {
    let f = Fixture::new();
    let added = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "k5".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("k5");
    commit(&added.path, "work");
    let own = f.cache_entries(&git_dir_of(&added.path), false);
    fs::remove_dir_all(&added.path).expect("rm worktree");
    let err = remove(&f.env(&f.primary), "core-k5", false, &mut Vec::new())
        .expect_err("missing unmerged");
    assert!(err.to_string().contains("not in the local main"));
    remove(&f.env(&f.primary), "core-k5", true, &mut Vec::new()).expect("force missing");
    assert_eq!(
        run_cmd(&f.primary, "git", &["branch", "--list", "lane/core/k5"]),
        ""
    );
    assert!(!run_cmd(&f.primary, "git", &["worktree", "list"]).contains("core-k5"));
    all_exist(&own, false);

    run_cmd(&f.primary, "git", &["branch", "topic"]);
    let adopted = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "topic".into(),
            adopt: Some("topic".into()),
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("adopt");
    commit(&adopted.path, "work");
    remove(&f.env(&f.primary), "core-topic", false, &mut Vec::new()).expect("remove adopted");
    assert!(!exists(&adopted.path));
    assert!(!run_cmd(&f.primary, "git", &["branch", "--list", "topic"]).is_empty());

    let again = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "topic".into(),
            adopt: Some("topic".into()),
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("re-adopt");
    remove(&f.env(&f.primary), "core-topic", true, &mut Vec::new()).expect("force adopted");
    assert!(!exists(&again.path));
    assert_eq!(
        run_cmd(&f.primary, "git", &["branch", "--list", "topic"]),
        ""
    );
}
