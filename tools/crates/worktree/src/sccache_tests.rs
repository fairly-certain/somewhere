//! Unit tests for sccache detection, warnings, and legacy config removal.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::prune::{PruneOptions, prune};
use crate::remove::remove;
use crate::sccache::{SCCACHE_CONFIG, at_least, sccache_warning};
use crate::usercargo::{SccacheSetupRequest, setup_sccache};
use crate::worktree::{AddRequest, Env, add, exists};
use crate::worktree_tests::{Fixture, fixed_now};

fn legacy_config(dir: &Path) -> String {
    format!(
        "# Written once by forge-worktree add (docs/contributing/README.md, \"Agent worktrees\").\n[build]\nrustc-wrapper = \"sccache\"\n\n[env]\nSCCACHE_DIR = \"{}\"\nSCCACHE_CACHE_SIZE = \"20G\"\nSCCACHE_IGNORE_SERVER_IO_ERROR = \"1\"\n",
        dir.display()
    )
}

pub(crate) fn sccache_fixture() -> (Fixture, Arc<std::sync::Mutex<String>>, impl Fn() -> Env) {
    let f = Fixture::new();
    fs::create_dir_all(f.primary.join("cli")).expect("mkdir cli");
    fs::write(
        f.primary.join("cli").join("Makefile"),
        "GO ?= go\nSCCACHE_VERSION ?= 0.19.0\n",
    )
    .expect("write Makefile");
    let have = Arc::new(std::sync::Mutex::new("0.19.0".to_owned()));
    let have_for_env = Arc::clone(&have);
    let primary = f.primary.clone();
    let cache = f.cache.clone();
    let push = f.push.clone();
    let sccache_dir = f.tmp.join("sccache");
    let cargo_home = f.tmp.join("cargo");
    let free = Arc::clone(&f.free);
    let push_hook = Arc::clone(&f.push_hook);
    let make_env = move || {
        let h = Arc::clone(&have_for_env);
        let free_c = Arc::clone(&free);
        let push_c = Arc::clone(&push_hook);
        Env {
            dir: primary.clone(),
            cache_root: cache.clone(),
            push_root: push.clone(),
            free_bytes: Some(Arc::new(move |_| Ok(free_c.load(Ordering::Relaxed)))),
            push_hook_running: Some(Arc::new(move || push_c.load(Ordering::Relaxed))),
            sccache: Some(Arc::new(move || h.lock().expect("lock").clone())),
            sccache_dir: sccache_dir.clone(),
            sccache_start: Some(Arc::new(|_| Ok(()))),
            sccache_state: None,
            cargo_home: cargo_home.clone(),
            go: None,
            docker: None,
            bun_install: None,
        }
    };
    (f, have, make_env)
}

#[test]
fn at_least_version_comparison() {
    for (have, want, ok) in [
        ("0.19.0", "0.19.0", true),
        ("0.19.1", "0.19.0", true),
        ("0.20", "0.19.0", true),
        ("1.0.0", "0.19.0", true),
        ("0.18.9", "0.19.0", false),
        ("0.19", "0.19.1", false),
    ] {
        assert_eq!(at_least(have, want), ok, "at_least({have}, {want})");
    }
}

#[test]
fn add_writes_no_sccache_configuration() {
    let (f, have, env) = sccache_fixture();
    let legacy = f.primary.join(SCCACHE_CONFIG);
    let user = f.tmp.join("cargo").join("config.toml");

    let added = add(
        &env(),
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
    assert!(
        added
            .sccache
            .contains("not set up for this user: make sccache-setup")
    );
    assert!(!exists(&legacy));
    assert!(!exists(&user));

    fs::create_dir_all(legacy.parent().expect("parent")).expect("mkdir");
    fs::write(&legacy, legacy_config(&f.tmp.join("sccache"))).expect("write legacy");
    let added = add(
        &env(),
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
    assert!(added.sccache.contains(&format!(
        "{} makes sccache the rustc wrapper of every agent worktree; make sccache-setup replaces it",
        legacy.display()
    )));

    setup_sccache(
        &env(),
        &SccacheSetupRequest {
            dry_run: false,
            cargo_home: env().cargo_home,
            now: fixed_now(),
        },
        &mut Vec::new(),
    )
    .expect("setup");
    assert!(!exists(&legacy));
    assert!(exists(&user));

    let added = add(
        &env(),
        &AddRequest {
            lane: "core".into(),
            name: "c".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("add c");
    assert!(added.sccache.contains(&format!(
        "{} makes sccache 0.19.0 the rustc wrapper of every Cargo build",
        user.display()
    )));
    assert!(!exists(&legacy));

    *have.lock().expect("lock") = String::new();
    let added = add(
        &env(),
        &AddRequest {
            lane: "core".into(),
            name: "d".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("add d");
    assert!(added.sccache.contains("WARNING"));
    assert!(added.sccache.contains("every Cargo build fails"));
    assert!(added.sccache.contains("sccache-unset"));

    let w = sccache_warning(&env()).expect("warning");
    assert!(w.contains(&user.display().to_string()));
    assert!(w.contains("no sccache is on PATH"));
    assert!(!exists(&f.primary.join(".cargo")));
}

#[test]
fn broken_sccache_is_warned_and_removed() {
    let (f, have, env) = sccache_fixture();
    let legacy = f.primary.join(SCCACHE_CONFIG);
    let write_legacy = || {
        fs::create_dir_all(legacy.parent().expect("parent")).expect("mkdir");
        fs::write(&legacy, legacy_config(&f.tmp.join("sccache"))).expect("write legacy");
    };
    add(
        &env(),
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
    write_legacy();
    assert_eq!(sccache_warning(&env()).expect("warning"), "");
    let res = prune(&env(), &PruneOptions::default(), &mut Vec::new()).expect("prune");
    assert!(res.sccache_removed.is_none());
    assert!(exists(&legacy));

    *have.lock().expect("lock") = String::new();
    let w = sccache_warning(&env()).expect("warning");
    assert!(w.contains("no sccache is on PATH"));
    assert!(w.contains("Cargo fails in every agent worktree"));

    let dry = prune(
        &env(),
        &PruneOptions {
            dry_run: true,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("dry prune");
    assert_eq!(dry.sccache_removed, Some(legacy.clone()));
    assert!(exists(&legacy));

    let res = prune(&env(), &PruneOptions::default(), &mut Vec::new()).expect("prune");
    assert_eq!(res.sccache_removed, Some(legacy.clone()));
    assert!(!exists(&legacy));

    *have.lock().expect("lock") = "0.19.0".to_owned();
    write_legacy();
    let user = f.tmp.join("cargo").join("config.toml");
    fs::create_dir_all(user.parent().expect("parent")).expect("mkdir");
    fs::write(&user, "[build]\nrustc-wrapper = \"sccache\"\n").expect("write user");
    let res = prune(&env(), &PruneOptions::default(), &mut Vec::new()).expect("prune redundant");
    assert_eq!(res.sccache_removed, Some(legacy.clone()));
    assert!(res.sccache_why.contains("redundant"));
    assert!(!exists(&legacy));

    write_legacy();
    remove(&env(), "core-a", true, &mut Vec::new()).expect("remove last");
    assert!(!exists(&legacy));
}
