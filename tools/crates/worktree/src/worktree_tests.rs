//! Shared test fixture and unit tests for `add`, `hook_key`, and bun install.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use jiff::Timestamp;
use sw_tools_core::process::{CommandSpec, look_path, run_captured};

use crate::worktree::{
    ADOPTED_FILE, AddRequest, Env, GIB, LANE_FILE, add, cksum, exists, hook_key,
};

pub(crate) fn fixed_now() -> Timestamp {
    "2026-11-17T09:00:00Z".parse().expect("fixed timestamp")
}

pub(crate) fn set_mtime(path: &Path, ts: Timestamp) {
    let sys: SystemTime = ts.into();
    let f = File::open(path).expect("open for mtime");
    f.set_modified(sys).expect("set_modified");
}

pub(crate) fn run_cmd(dir: &Path, program: &str, args: &[&str]) -> String {
    let spec = CommandSpec::new(program)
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
    let out = run_captured(&spec).expect("run command");
    assert!(
        out.success,
        "{program} {}: exit {}: {}",
        args.join(" "),
        out.code,
        out.stderr_trimmed()
    );
    out.stdout_trimmed().expect("utf8 stdout")
}

pub(crate) struct Fixture {
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) tmp: PathBuf,
    pub(crate) primary: PathBuf,
    pub(crate) cache: PathBuf,
    pub(crate) push: PathBuf,
    pub(crate) free: Arc<AtomicU64>,
    pub(crate) push_hook: Arc<std::sync::atomic::AtomicBool>,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = fs::canonicalize(dir.path()).expect("canonicalize tmp");
        let primary = tmp.join("repo");
        let cache = tmp.join("cache").join("somewhere").join("pre-commit");
        let push = tmp.join("cache").join("somewhere").join("pre-push");
        let origin = tmp.join("origin.git");
        run_cmd(
            &tmp,
            "git",
            &[
                "init",
                "--bare",
                "-b",
                "main",
                origin.to_str().expect("str"),
            ],
        );
        run_cmd(
            &tmp,
            "git",
            &[
                "clone",
                "-q",
                origin.to_str().expect("str"),
                primary.to_str().expect("str"),
            ],
        );
        run_cmd(&primary, "git", &["checkout", "-q", "-b", "main"]);
        run_cmd(&primary, "git", &["config", "user.name", "t"]);
        run_cmd(&primary, "git", &["config", "user.email", "t@example.com"]);
        fs::write(
            primary.join(".git").join("info").join("exclude"),
            ".claude/\n",
        )
        .expect("write exclude");
        commit(&primary, "one");
        run_cmd(&primary, "git", &["push", "-q", "origin", "main"]);
        commit(&primary, "two");
        fs::create_dir_all(&cache).expect("mkdir cache");
        fs::create_dir_all(&push).expect("mkdir push");
        Self {
            _dir: dir,
            tmp,
            primary,
            cache,
            push,
            free: Arc::new(AtomicU64::new(500 * GIB)),
            push_hook: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub(crate) fn env(&self, dir: &Path) -> Env {
        let free = Arc::clone(&self.free);
        let push_hook = Arc::clone(&self.push_hook);
        Env {
            dir: dir.to_path_buf(),
            cache_root: self.cache.clone(),
            push_root: self.push.clone(),
            free_bytes: Some(Arc::new(move |_| Ok(free.load(Ordering::Relaxed)))),
            push_hook_running: Some(Arc::new(move || push_hook.load(Ordering::Relaxed))),
            sccache: None,
            sccache_dir: PathBuf::new(),
            sccache_start: None,
            sccache_state: None,
            cargo_home: PathBuf::new(),
            go: None,
            docker: None,
            bun_install: None,
        }
    }

    pub(crate) fn cache_entries(&self, git_dir: &str, legacy: bool) -> Vec<PathBuf> {
        let key = hook_key(git_dir);
        let mut paths = Vec::new();
        for name in [key.clone(), format!("{key}-cargo-target")] {
            let p = self.cache.join(&name).join("cli");
            fs::create_dir_all(&p).expect("mkdir");
            fs::write(p.join("file"), "cached").expect("write");
            paths.push(self.cache.join(&name));
        }
        if !legacy {
            let owner = self.cache.join(format!("{key}.owner"));
            fs::write(&owner, format!("{git_dir}\n")).expect("write owner");
            paths.push(owner);
        }
        paths
    }
}

pub(crate) fn commit(dir: &Path, name: &str) -> String {
    fs::write(dir.join(name), name).expect("write commit file");
    run_cmd(dir, "git", &["add", name]);
    run_cmd(dir, "git", &["commit", "-q", "-m", name]);
    run_cmd(dir, "git", &["rev-parse", "HEAD"])
}

pub(crate) fn git_dir_of(dir: &Path) -> String {
    run_cmd(dir, "git", &["rev-parse", "--absolute-git-dir"])
}

pub(crate) fn all_exist(paths: &[PathBuf], want: bool) {
    for p in paths {
        assert_eq!(exists(p), want, "{} exists: want {want}", p.display());
    }
}

#[test]
fn hook_key_matches_cksum() {
    let cases = [
        ("/home/dev/Development/somewhere/.git", "1337184556"),
        (
            "/home/dev/Development/somewhere/.git/worktrees/agent-a29251a446d961e64",
            "1054092295",
        ),
        ("a", "2418082923"),
    ];
    for (input, want) in cases {
        assert_eq!(hook_key(input), want, "hook_key({input:?})");
    }
    assert_eq!(cksum(&[]), 4_294_967_295);
    if look_path("cksum").is_some() {
        let input = "/a/long/path/that/needs/two/length/bytes".repeat(9);
        let spec = CommandSpec::new("cksum").stdin(format!("{input}\n").into_bytes());
        let out = run_captured(&spec).expect("cksum");
        assert!(out.success);
        let text = out.stdout_trimmed().expect("utf8");
        let want = text.split_whitespace().next().expect("cksum field");
        assert_eq!(hook_key(&input), want);
    }
}

#[test]
fn add_starts_from_local_main_and_records_lane() {
    let f = Fixture::new();
    let local = run_cmd(&f.primary, "git", &["rev-parse", "main"]);
    let origin = run_cmd(&f.primary, "git", &["rev-parse", "origin/main"]);
    assert_ne!(local, origin);

    let mut out = Vec::new();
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
        &mut out,
    )
    .expect("add");
    let want = f.primary.join(".claude").join("worktrees").join("core-k5");
    assert_eq!(added.path, want);
    assert_eq!(added.branch, "lane/core/k5");
    assert_eq!(added.commit, local);
    assert!(!added.adopted);
    assert_eq!(run_cmd(&want, "git", &["rev-parse", "HEAD"]), local);
    let git_dir = PathBuf::from(git_dir_of(&want));
    assert_eq!(
        fs::read_to_string(git_dir.join(LANE_FILE)).expect("lane file"),
        "core\n"
    );
    assert!(!exists(&git_dir.join(ADOPTED_FILE)));

    let second = add(
        &f.env(&want),
        &AddRequest {
            lane: "checks".into(),
            name: "two".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut out,
    )
    .expect("add from worktree");
    assert_eq!(
        second.path,
        f.primary
            .join(".claude")
            .join("worktrees")
            .join("checks-two")
    );

    run_cmd(&f.primary, "git", &["branch", "topic", "main~1"]);
    let adopted = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "families".into(),
            name: "topic".into(),
            adopt: Some("topic".into()),
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut out,
    )
    .expect("adopt");
    assert_eq!(adopted.branch, "topic");
    assert!(adopted.adopted);
    assert_eq!(
        run_cmd(&adopted.path, "git", &["branch", "--show-current"]),
        "topic"
    );
    assert!(exists(
        &PathBuf::from(git_dir_of(&adopted.path)).join(ADOPTED_FILE)
    ));
}

#[test]
fn add_refusals() {
    let f = Fixture::new();
    let long = "a".repeat(32);
    for (lane, name) in [
        ("kernel", "k5"),
        ("", "k5"),
        ("core", "K5"),
        ("core", "-k5"),
        ("core", "../k5"),
        ("core", long.as_str()),
    ] {
        let res = add(
            &f.env(&f.primary),
            &AddRequest {
                lane: lane.into(),
                name: name.into(),
                adopt: None,
                remote: false,
                min_free_gib: None,
                reserve_gib: None,
            },
            &mut Vec::new(),
        );
        assert!(res.is_err(), "add ({lane}, {name}) unexpectedly succeeded");
    }

    f.free.store(189 * GIB, Ordering::Relaxed);
    let err = add(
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
    .expect_err("189 GiB must fail");
    assert!(err.to_string().contains("under the floor of 150 GiB"));
    assert!(!exists(
        &f.primary.join(".claude").join("worktrees").join("core-k5")
    ));

    add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "k5".into(),
            adopt: None,
            remote: false,
            min_free_gib: Some(100),
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("floor 100");

    f.free.store(190 * GIB, Ordering::Relaxed);
    add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "k6".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("exact floor");

    f.free.store(25 * GIB, Ordering::Relaxed);
    assert!(
        add(
            &f.env(&f.primary),
            &AddRequest {
                lane: "core".into(),
                name: "k7".into(),
                adopt: None,
                remote: false,
                min_free_gib: Some(1),
                reserve_gib: None,
            },
            &mut Vec::new(),
        )
        .is_err()
    );
    add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "k7".into(),
            adopt: None,
            remote: false,
            min_free_gib: Some(1),
            reserve_gib: Some(10),
        },
        &mut Vec::new(),
    )
    .expect("reserve 10");
}

#[test]
fn add_remote_zero_reserve() {
    let f = Fixture::new();
    f.free.store(150 * GIB, Ordering::Relaxed);
    assert!(
        add(
            &f.env(&f.primary),
            &AddRequest {
                lane: "core".into(),
                name: "r1".into(),
                adopt: None,
                remote: false,
                min_free_gib: None,
                reserve_gib: None,
            },
            &mut Vec::new(),
        )
        .is_err()
    );
    let added = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "r1".into(),
            adopt: None,
            remote: true,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("remote add");
    assert!(added.remote);

    f.free.store(149 * GIB, Ordering::Relaxed);
    let err = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "r2".into(),
            adopt: None,
            remote: true,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect_err("149 GiB remote");
    assert!(err.to_string().contains("under the floor of 150 GiB"));

    f.free.store(159 * GIB, Ordering::Relaxed);
    let err = add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "r3".into(),
            adopt: None,
            remote: true,
            min_free_gib: None,
            reserve_gib: Some(10),
        },
        &mut Vec::new(),
    )
    .expect_err("explicit reserve 10");
    assert!(err.to_string().contains("after 10 GiB"));

    f.free.store(160 * GIB, Ordering::Relaxed);
    add(
        &f.env(&f.primary),
        &AddRequest {
            lane: "core".into(),
            name: "r3".into(),
            adopt: None,
            remote: true,
            min_free_gib: None,
            reserve_gib: Some(10),
        },
        &mut Vec::new(),
    )
    .expect("160 GiB with reserve 10");
}

#[test]
fn add_runs_best_effort_bun_install() {
    let f = Fixture::new();
    let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let called_clone = Arc::clone(&called);
    let mut env = f.env(&f.primary);
    env.bun_install = Some(Arc::new(move |_| {
        called_clone.store(true, Ordering::Relaxed);
        Ok(())
    }));
    add(
        &env,
        &AddRequest {
            lane: "checks".into(),
            name: "no-lock".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut Vec::new(),
    )
    .expect("no-lock");
    assert!(!called.load(Ordering::Relaxed));

    commit(&f.primary, "bun.lock");

    let mut out = Vec::new();
    add(
        &env,
        &AddRequest {
            lane: "checks".into(),
            name: "bun-ok".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut out,
    )
    .expect("bun-ok");
    assert!(called.load(Ordering::Relaxed));
    assert!(String::from_utf8_lossy(&out).contains("bun: populated node_modules offline"));

    env.bun_install = Some(Arc::new(|_| {
        Err(crate::WorktreeError::Message("offline cache miss".into()))
    }));
    out.clear();
    add(
        &env,
        &AddRequest {
            lane: "checks".into(),
            name: "bun-miss".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut out,
    )
    .expect("bun-miss");
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("bun: offline bun install skipped"));
    assert!(text.contains("offline cache miss"));

    env.bun_install = Some(Arc::new(|_| Err(crate::WorktreeError::BunNotFound)));
    out.clear();
    add(
        &env,
        &AddRequest {
            lane: "checks".into(),
            name: "bun-absent".into(),
            adopt: None,
            remote: false,
            min_free_gib: None,
            reserve_gib: None,
        },
        &mut out,
    )
    .expect("bun-absent");
    assert!(
        String::from_utf8_lossy(&out).contains("bun: not on PATH; skipping offline bun install")
    );
}
