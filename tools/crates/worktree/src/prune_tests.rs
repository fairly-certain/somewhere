//! Unit tests for `sw-worktree prune` cache/push-tree/lane-branch handling and `list`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::list::{disk_usage, list};
use crate::prune::{PruneOptions, prune};
use crate::worktree::{AddRequest, add, exists};
use crate::worktree_tests::{
    Fixture, all_exist, commit, fixed_now, git_dir_of, run_cmd, set_mtime,
};

#[test]
fn prune_cache_entries() {
    let f = Fixture::new();
    let now = fixed_now();
    let thirty_days_ago = now
        .checked_sub(jiff::SignedDuration::from_hours(30 * 24))
        .expect("ts");
    let ten_days_ago = now
        .checked_sub(jiff::SignedDuration::from_hours(10 * 24))
        .expect("ts");

    let live = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "live".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("live");
    let mut kept = f.cache_entries(&git_dir_of(&f.primary), true);
    for p in &kept {
        set_mtime(p, thirty_days_ago);
    }
    kept.extend(f.cache_entries(&git_dir_of(&live.path), false));

    let orphan = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "orphan".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("orphan");
    let orphans = f.cache_entries(&git_dir_of(&orphan.path), false);
    fs::remove_dir_all(&orphan.path).expect("rm orphan");

    let clone = f.tmp.join("clone");
    run_cmd(
        &f.tmp,
        "git",
        &[
            "clone",
            "-q",
            f.primary.to_str().expect("str"),
            clone.to_str().expect("str"),
        ],
    );
    kept.extend(f.cache_entries(&git_dir_of(&clone), false));

    let forged = f.cache_entries(
        f.tmp.join("gone").join(".git").to_str().expect("str"),
        false,
    );
    fs::write(
        &forged[2],
        format!("{}\n", f.tmp.join("elsewhere").join(".git").display()),
    )
    .expect("forge owner");
    kept.extend(forged);

    let old = f.cache_entries(f.tmp.join("old").join(".git").to_str().expect("str"), true);
    for p in &old {
        set_mtime(p, ten_days_ago);
    }
    let fresh = f.cache_entries(
        f.tmp.join("fresh").join(".git").to_str().expect("str"),
        true,
    );
    for p in &fresh {
        set_mtime(p, now);
    }
    let others = vec![
        f.cache.join("notes"),
        f.cache.join("123-other"),
        f.cache.join("x123"),
    ];
    for p in &others {
        fs::create_dir(p).expect("mkdir other");
    }

    let dry = prune(
        &f.env(&f.primary),
        &PruneOptions {
            dry_run: true,
            now: Some(now),
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("dry prune");
    assert_eq!(dry.removed.len(), 3);
    assert!(dry.bytes > 0);
    assert_eq!(dry.legacy_kept, 4);
    assert!(dry.legacy_bytes > 0);
    all_exist(&orphans, true);

    let result = prune(
        &f.env(&f.primary),
        &PruneOptions {
            now: Some(now),
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("prune");
    assert_eq!(result.removed.len(), 3);
    assert_eq!(result.legacy_kept, 4);
    all_exist(&orphans, false);
    all_exist(&kept, true);
    all_exist(&old, true);
    all_exist(&fresh, true);
    all_exist(&others, true);
    assert!(!run_cmd(&f.primary, "git", &["worktree", "list"]).contains("core-orphan"));

    let legacy = prune(
        &f.env(&f.primary),
        &PruneOptions {
            now: Some(now),
            legacy_older_than: Some(Duration::from_secs(7 * 24 * 3600)),
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("legacy prune");
    assert_eq!(legacy.removed.len(), 2);
    assert_eq!(legacy.legacy_kept, 2);
    all_exist(&old, false);
    all_exist(&kept, true);
    all_exist(&fresh, true);
    all_exist(&others, true);

    let mut env = f.env(&f.primary);
    env.cache_root = f.cache.join("absent");
    prune(
        &env,
        &PruneOptions {
            now: Some(now),
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("absent cache root");
}

#[test]
fn prune_push_trees_and_lane_branches() {
    let f = Fixture::new();
    let now = fixed_now();
    let tree = f.push.join("tree.Ab12Cd");
    run_cmd(
        &f.primary,
        "git",
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            tree.to_str().expect("str"),
            "main",
        ],
    );
    let stray = f.push.join("tree.Zz99Zz");
    fs::create_dir(&stray).expect("mkdir stray");
    add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "live".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("live");
    run_cmd(&f.primary, "git", &["branch", "lane/core/left"]);

    f.push_hook.store(true, Ordering::Relaxed);
    let res = prune(
        &f.env(&f.primary),
        &PruneOptions {
            now: Some(now),
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("prune while running");
    assert_eq!(res.push_trees_kept.len(), 1);
    assert!(exists(&tree));
    assert_eq!(res.lane_branches, vec!["lane/core/left".to_owned()]);

    f.push_hook.store(false, Ordering::Relaxed);
    let dry = prune(
        &f.env(&f.primary),
        &PruneOptions {
            dry_run: true,
            now: Some(now),
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("dry prune push tree");
    assert_eq!(dry.removed, vec![tree.clone()]);
    assert!(exists(&tree));

    let res = prune(
        &f.env(&f.primary),
        &PruneOptions {
            now: Some(now),
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("prune push tree");
    assert_eq!(res.removed, vec![tree.clone()]);
    assert!(!exists(&tree));
    assert!(exists(&stray));
    assert!(!run_cmd(&f.primary, "git", &["branch", "--list", "lane/core/left"]).is_empty());
}

#[test]
fn list_reports_rows_and_excludes_nested_sizes() {
    let f = Fixture::new();
    let env = f.env(&f.primary);
    let ahead = add(
        &env,
        &AddRequest {
            lane: "core".into(),
            name: "ahead".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("ahead");
    commit(&ahead.path, "a1");
    commit(&ahead.path, "a2");
    f.cache_entries(&git_dir_of(&ahead.path), false);

    let behind = add(
        &env,
        &AddRequest {
            lane: "checks".into(),
            name: "behind".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("behind");
    fs::write(behind.path.join("one"), "edited").expect("edit");
    commit(&f.primary, "three");

    let foreign = f.tmp.join("foreign");
    run_cmd(
        &f.primary,
        "git",
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            foreign.to_str().expect("str"),
            "main~2",
        ],
    );

    let rows = list(&env).expect("list");
    assert_eq!(rows.len(), 4);
    assert!(rows[0].primary);
    assert_eq!(PathBuf::from(&rows[0].path), f.primary);
    let a = rows.iter().find(|r| r.name == "core-ahead").expect("ahead");
    let b = rows
        .iter()
        .find(|r| r.name == "checks-behind")
        .expect("behind");
    let x = rows.iter().find(|r| r.name == "foreign").expect("foreign");
    assert_eq!(a.lane, "core");
    assert_eq!(a.ahead, 2);
    assert_eq!(a.behind, 1);
    assert!(!a.dirty);
    assert_eq!(a.branch, "lane/core/ahead");
    assert!(a.hook_cache_bytes > 0);
    assert!(a.bytes > 0);
    assert_eq!(b.lane, "checks");
    assert_eq!(b.ahead, 0);
    assert_eq!(b.behind, 1);
    assert!(b.dirty);
    assert_eq!(x.lane, "");
    assert_eq!(x.branch, "");
    assert_eq!(x.behind, 2);
    assert_eq!(x.ahead, 0);
    assert_eq!(rows[0].ahead, 0);
    assert_eq!(rows[0].behind, 0);
    assert!(!rows[0].dirty);
    assert!(rows[0].bytes > 0);
    assert!(rows[0].bytes < disk_usage(&f.primary, &[]));
}
