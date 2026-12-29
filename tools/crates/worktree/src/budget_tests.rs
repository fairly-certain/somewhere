//! Unit tests for target budgets, incremental folder aging, and LRU eviction.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use jiff::SignedDuration;
use sw_tools_core::fs::{flock_exclusive, flock_unlock};

use crate::prune::{PruneOptions, prune};
use crate::worktree::{AddRequest, add, exists};
use crate::worktree_tests::{Fixture, all_exist, fixed_now, run_cmd, set_mtime};

pub(crate) fn fill(kib: usize, dirs: &[PathBuf]) {
    for dir in dirs {
        fs::create_dir_all(dir).expect("mkdir");
        fs::write(dir.join("data"), vec![0u8; kib << 10]).expect("write data");
    }
}

fn write_target(worktree: &Path, kib: usize) -> PathBuf {
    let target = worktree.join("target");
    fill(
        kib,
        &[
            target.join("debug").join("incremental"),
            target.join("debug").join("deps"),
        ],
    );
    fs::write(target.join("debug").join(".cargo-lock"), "").expect("lock file");
    target
}

fn hold_lock(target: &Path) -> File {
    let lock_path = target.join("debug").join(".cargo-lock");
    if !exists(&lock_path) {
        fs::create_dir_all(lock_path.parent().expect("parent")).expect("mkdir");
        fs::write(&lock_path, "").expect("create lock");
    }
    let f = File::open(&lock_path).expect("open lock");
    assert!(flock_exclusive(&f, true).expect("flock"));
    f
}

#[test]
fn prune_trims_targets_over_budget() {
    let f = Fixture::new();
    let mut targets = Vec::new();
    for name in ["a", "b", "c"] {
        let added = add(
            &f.env(&f.primary),
            &AddRequest {
                lane: "core".into(),
                name: name.into(),
                adopt: None,
                remote: false,
                min_free_gib: None,
                reserve_gib: None,
            },
            &mut Vec::new(),
        )
        .expect("add");
        targets.push(write_target(&added.path, 512));
    }
    let primary_target = write_target(&f.primary, 512);
    let outside = f.tmp.join("outside");
    run_cmd(
        &f.primary,
        "git",
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            outside.to_str().expect("str"),
            "main",
        ],
    );
    let outside_target = write_target(&outside, 512);
    let push_tree = f.push.join("tree.abc123");
    run_cmd(
        &f.primary,
        "git",
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            push_tree.to_str().expect("str"),
            "main",
        ],
    );
    f.push_hook.store(true, Ordering::Relaxed);
    let untouched = write_target(&push_tree, 512);

    let lock = hold_lock(&targets[2]);
    let by_target = |r: &crate::prune::PruneResult| -> BTreeMap<PathBuf, String> {
        r.targets
            .iter()
            .map(|a| (a.target.clone(), a.action.clone()))
            .collect()
    };

    let dry = prune(
        &f.env(&f.primary),
        &PruneOptions {
            dry_run: true,
            target_budget: 768 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("dry prune");
    let got = by_target(&dry);
    assert_eq!(
        got.get(&targets[0]).map(String::as_str),
        Some("incremental")
    );
    assert_eq!(
        got.get(&targets[1]).map(String::as_str),
        Some("incremental")
    );
    assert_eq!(got.get(&targets[2]).map(String::as_str), Some("locked"));
    assert_eq!(
        got.get(&outside_target).map(String::as_str),
        Some("incremental")
    );
    assert!(!got.contains_key(&primary_target));
    all_exist(
        &[
            targets[0].join("debug").join("incremental"),
            targets[1].join("debug").join("incremental"),
            outside_target.join("debug").join("incremental"),
        ],
        true,
    );

    let res = prune(
        &f.env(&f.primary),
        &PruneOptions {
            target_budget: 768 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("prune");
    let got = by_target(&res);
    assert_eq!(
        got.get(&targets[0]).map(String::as_str),
        Some("incremental")
    );
    assert_eq!(got.get(&targets[2]).map(String::as_str), Some("locked"));
    assert_eq!(
        got.get(&outside_target).map(String::as_str),
        Some("incremental")
    );
    all_exist(
        &[
            targets[0].join("debug").join("incremental"),
            outside_target.join("debug").join("incremental"),
        ],
        false,
    );
    all_exist(
        &[
            targets[0].join("debug").join("deps"),
            outside_target.join("debug").join("deps"),
            targets[2].join("debug").join("incremental"),
            primary_target.join("debug").join("incremental"),
        ],
        true,
    );

    let res = prune(
        &f.env(&f.primary),
        &PruneOptions {
            target_budget: 256 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("small budget");
    let got = by_target(&res);
    assert_eq!(got.get(&targets[0]).map(String::as_str), Some("target"));
    assert_eq!(got.get(&targets[1]).map(String::as_str), Some("target"));
    assert_eq!(got.get(&outside_target).map(String::as_str), Some("target"));
    assert_eq!(got.get(&targets[2]).map(String::as_str), Some("locked"));
    all_exist(
        &[targets[0].clone(), targets[1].clone(), outside_target],
        false,
    );
    all_exist(&[targets[2].clone(), primary_target.clone()], true);

    flock_unlock(&lock).expect("unlock");
    drop(lock);
    let res = prune(
        &f.env(&f.primary),
        &PruneOptions {
            target_budget: 256 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("released");
    assert_eq!(res.targets.len(), 1);
    assert_eq!(res.targets[0].action, "target");
    all_exist(&[targets[2].clone()], false);
    all_exist(&[primary_target, untouched], true);
}

#[test]
fn prune_primary_target_over_budget() {
    let f = Fixture::new();
    let target = write_target(&f.primary, 512);
    let others = vec![target.join("gates"), target.join("dist")];
    fill(512, &others);

    let lock = hold_lock(&target);
    let res = prune(
        &f.env(&f.primary),
        &PruneOptions {
            primary_target_budget: 1700 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("locked");
    assert_eq!(
        res.primary.as_ref().map(|p| p.action.as_str()),
        Some("locked")
    );
    all_exist(&[target.join("debug").join("incremental")], true);
    flock_unlock(&lock).expect("unlock");
    drop(lock);

    let dry = prune(
        &f.env(&f.primary),
        &PruneOptions {
            dry_run: true,
            primary_target_budget: 1700 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("dry");
    let p = dry.primary.expect("primary action");
    assert_eq!(p.action, "incremental");
    assert!(p.freed >= (512 << 10));
    all_exist(&[target.join("debug").join("incremental")], true);

    let res = prune(
        &f.env(&f.primary),
        &PruneOptions {
            primary_target_budget: 1700 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("incremental");
    assert_eq!(
        res.primary.as_ref().map(|p| p.action.as_str()),
        Some("incremental")
    );
    all_exist(&[target.join("debug").join("incremental")], false);
    all_exist(
        &[
            target.join("debug").join("deps"),
            others[0].clone(),
            others[1].clone(),
        ],
        true,
    );

    let res = prune(
        &f.env(&f.primary),
        &PruneOptions {
            primary_target_budget: 768 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("debug");
    assert_eq!(
        res.primary.as_ref().map(|p| p.action.as_str()),
        Some("debug")
    );
    all_exist(&[target.join("debug")], false);
    all_exist(&others, true);
    assert!(res.targets.is_empty());
}

#[test]
fn prune_ages_incremental_folders() {
    let f = Fixture::new();
    let added = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "a".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("add a");
    let locked = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "b".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("add b");

    let now = fixed_now();
    let old = now
        .checked_sub(SignedDuration::from_hours(10 * 24))
        .expect("old");
    let mut stale = Vec::new();
    let mut fresh = Vec::new();
    for wt in [&f.primary, &added.path, &locked.path] {
        let target = wt.join("target");
        let gone = vec![
            target
                .join("debug")
                .join("incremental")
                .join("forge_core-1abc"),
            target
                .join("x86_64-unknown-linux-gnu")
                .join("debug")
                .join("incremental")
                .join("forge_core-2def"),
        ];
        let kept = vec![
            target
                .join("debug")
                .join("incremental")
                .join("forge_cli-3fed"),
            target.join("debug").join("deps"),
        ];
        fill(64, &gone);
        fill(64, &kept);
        for dir in &gone {
            set_mtime(dir, old);
        }
        set_mtime(&kept[1], old);
        set_mtime(&kept[0], now);
        let mut kept_mut = kept;
        if wt == &locked.path {
            kept_mut.extend(gone);
        } else {
            stale.extend(gone);
        }
        fresh.extend(kept_mut);
    }
    let _lock = hold_lock(&locked.path.join("target"));
    let week = Duration::from_secs(7 * 24 * 3600);

    let res = prune(
        &f.env(&f.primary),
        &PruneOptions {
            now: Some(now),
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("days 0");
    assert!(res.aged.is_empty());

    let dry = prune(
        &f.env(&f.primary),
        &PruneOptions {
            dry_run: true,
            now: Some(now),
            incremental_age: Some(week),
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("dry age");
    assert_eq!(dry.aged.len(), 3);
    all_exist(&stale, true);
    let locked_target = locked.path.join("target");
    for a in &dry.aged {
        assert_eq!(a.folders, 2);
        assert_eq!(a.locked, a.target == locked_target);
        if !a.locked {
            assert!(a.freed >= (128 << 10));
        }
    }

    prune(
        &f.env(&f.primary),
        &PruneOptions {
            now: Some(now),
            incremental_age: Some(week),
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("age");
    all_exist(&stale, false);
    all_exist(&fresh, true);
}

#[test]
fn prune_total_target_budget_lru() {
    let f = Fixture::new();
    let older = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "old".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("old");
    let newer = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "new".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("new");
    let older_target = write_target(&older.path, 512);
    let newer_target = write_target(&newer.path, 512);
    let old_time = fixed_now()
        .checked_sub(SignedDuration::from_hours(2))
        .expect("old time");
    let new_time = fixed_now();
    for entry in walkdir::WalkDir::new(&older_target).into_iter().flatten() {
        set_mtime(entry.path(), old_time);
    }
    for entry in walkdir::WalkDir::new(&newer_target).into_iter().flatten() {
        set_mtime(entry.path(), new_time);
    }

    let dry = prune(
        &f.env(&f.primary),
        &PruneOptions {
            dry_run: true,
            target_budget: 2 << 20,
            total_target_budget: 1200 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("dry lru");
    assert_eq!(dry.targets.len(), 1);
    assert_eq!(dry.targets[0].target, older_target);
    assert_eq!(dry.targets[0].action, "target");
    all_exist(&[older_target.clone(), newer_target.clone()], true);

    let res = prune(
        &f.env(&f.primary),
        &PruneOptions {
            target_budget: 2 << 20,
            total_target_budget: 1200 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("lru");
    assert_eq!(res.targets.len(), 1);
    assert_eq!(res.targets[0].target, older_target);
    assert_eq!(res.targets[0].action, "target");
    all_exist(&[older_target], false);
    all_exist(&[newer_target], true);
}

#[cfg(unix)]
#[test]
fn prune_does_not_follow_or_delete_symlinked_incremental_dirs() {
    use std::os::unix::fs::symlink;

    let f = Fixture::new();
    let now = fixed_now();
    let old = now
        .checked_sub(SignedDuration::from_hours(10 * 24))
        .expect("old");
    let week = Duration::from_secs(7 * 24 * 3600);

    // Case 1: target/debug/incremental itself is a symlink to an external directory.
    let ext_inc = f.tmp.join("shared-incremental");
    let ext_old = ext_inc.join("old_crate");
    fill(64, std::slice::from_ref(&ext_old));
    fs::write(ext_inc.join("keep.txt"), b"shared").expect("write keep");
    set_mtime(&ext_old, old);

    let wt1 = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "sym-inc".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("add sym-inc");
    let t1_debug = wt1.path.join("target").join("debug");
    fill(64, &[t1_debug.join("deps")]);
    symlink(&ext_inc, t1_debug.join("incremental")).expect("symlink incremental");

    // Case 2: a child inside a real incremental dir is a symlink to an external directory.
    let ext_child = f.tmp.join("shared-child-crate");
    fill(64, std::slice::from_ref(&ext_child));
    set_mtime(&ext_child, old);

    let wt2 = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "sym-child".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("add sym-child");
    let t2_inc = wt2.path.join("target").join("debug").join("incremental");
    fs::create_dir_all(&t2_inc).expect("mkdir inc");
    symlink(&ext_child, t2_inc.join("linked_crate")).expect("symlink child");

    let _ = prune(
        &f.env(&f.primary),
        &PruneOptions {
            now: Some(now),
            incremental_age: Some(week),
            target_budget: 16 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("prune");

    all_exist(
        &[
            ext_old.join("data"),
            ext_inc.join("keep.txt"),
            ext_child.join("data"),
        ],
        true,
    );
}
