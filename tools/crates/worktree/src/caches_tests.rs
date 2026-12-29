//! Unit tests ported from `tools/internal/worktree/caches_test.go`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::WorktreeError;
use crate::budget_tests::fill;
use crate::prune::{PruneOptions, prune};
use crate::worktree::CommandFn;
use crate::worktree_tests::Fixture;

fn fake_command(
    ran: Arc<Mutex<Vec<String>>>,
    replies: BTreeMap<&'static str, String>,
    fail: BTreeMap<&'static str, String>,
) -> CommandFn {
    Arc::new(move |args: &[&str]| {
        let line = args.join(" ");
        ran.lock().expect("lock").push(line.clone());
        if let Some(err) = fail.get(line.as_str()) {
            return Err(WorktreeError::Message(err.clone()));
        }
        if let Some(out) = replies.get(line.as_str()) {
            return Ok(out.clone());
        }
        Err(WorktreeError::Message(format!(
            "unexpected command: {line}"
        )))
    })
}

#[test]
fn prune_go_cache() {
    let f = Fixture::new();
    let cache = f.tmp.join("go-build");
    fill(512, std::slice::from_ref(&cache));
    let ran = Arc::new(Mutex::new(Vec::new()));
    let mut env = f.env(&f.primary);
    env.go = Some(fake_command(
        Arc::clone(&ran),
        BTreeMap::from([
            ("env GOCACHE", cache.display().to_string()),
            ("clean -cache", String::new()),
        ]),
        BTreeMap::new(),
    ));

    let res = prune(
        &env,
        &PruneOptions {
            go_cache_budget: 1 << 20,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("under");
    let g = res.go_cache.expect("go_cache");
    assert!(!g.cleaned);
    assert!(g.bytes >= (512 << 10));
    assert_eq!(g.dir, cache);

    let res = prune(
        &env,
        &PruneOptions {
            dry_run: true,
            go_cache_budget: 256 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("dry run");
    let g = res.go_cache.expect("go_cache");
    assert!(g.cleaned);
    assert_eq!(g.freed, g.bytes);
    assert_eq!(
        ran.lock().expect("lock").join(";"),
        "env GOCACHE;env GOCACHE"
    );

    prune(
        &env,
        &PruneOptions {
            go_cache_budget: 256 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("over");
    assert_eq!(
        ran.lock().expect("lock").last().map(String::as_str),
        Some("clean -cache")
    );

    let res = prune(&env, &PruneOptions::default(), &mut Vec::new()).expect("no budget");
    assert!(res.go_cache.is_none());

    env.go = Some(fake_command(
        ran,
        BTreeMap::new(),
        BTreeMap::from([("env GOCACHE", "go broke".to_owned())]),
    ));
    let err = prune(
        &env,
        &PruneOptions {
            go_cache_budget: 256 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect_err("failing go");
    assert!(err.to_string().contains("go broke"));
}

#[test]
fn prune_go_mod_cache() {
    let f = Fixture::new();
    let modcache = f.tmp.join("gomodcache");
    fill(512, std::slice::from_ref(&modcache));
    let ran = Arc::new(Mutex::new(Vec::new()));
    let mut env = f.env(&f.primary);
    env.go = Some(fake_command(
        Arc::clone(&ran),
        BTreeMap::from([
            ("env GOMODCACHE", modcache.display().to_string()),
            ("clean -modcache", String::new()),
        ]),
        BTreeMap::new(),
    ));

    let res = prune(
        &env,
        &PruneOptions {
            go_mod_cache_budget: 1 << 20,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("under");
    let m = res.go_mod_cache.expect("go_mod_cache");
    assert!(!m.cleaned);
    assert!(m.bytes >= (512 << 10));
    assert_eq!(m.dir, modcache);

    let res = prune(
        &env,
        &PruneOptions {
            dry_run: true,
            go_mod_cache_budget: 256 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("dry run");
    let m = res.go_mod_cache.expect("go_mod_cache");
    assert!(m.cleaned);
    assert_eq!(m.freed, m.bytes);

    prune(
        &env,
        &PruneOptions {
            go_mod_cache_budget: 256 << 10,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("over");
    assert_eq!(
        ran.lock().expect("lock").last().map(String::as_str),
        Some("clean -modcache")
    );
}

#[test]
fn prune_docker_volumes() {
    let f = Fixture::new();
    let mut env = f.env(&f.primary);
    let res = prune(
        &env,
        &PruneOptions {
            docker_volumes: true,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("absent");
    assert_eq!(
        res.docker.as_ref().map(|d| d.skipped.as_str()),
        Some("docker is not on PATH")
    );

    let ran = Arc::new(Mutex::new(Vec::new()));
    env.docker = Some(fake_command(
        Arc::clone(&ran),
        BTreeMap::new(),
        BTreeMap::from([(
            "info --format {{.ServerVersion}}",
            "Cannot connect to the Docker daemon".to_owned(),
        )]),
    ));
    let res = prune(
        &env,
        &PruneOptions {
            docker_volumes: true,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("not answering");
    assert!(
        res.docker
            .as_ref()
            .is_some_and(|d| d.skipped.contains("Cannot connect"))
    );

    let a = "a".repeat(64);
    let b = "0b".repeat(32);
    let short = "c".repeat(63);
    let ran = Arc::new(Mutex::new(Vec::new()));
    env.docker = Some(fake_command(
        Arc::clone(&ran),
        BTreeMap::from([
            ("info --format {{.ServerVersion}}", "29.0.0".to_owned()),
            (
                "volume ls -qf dangling=true",
                format!("{a}\n{b}\nforge-postgres\n{short}"),
            ),
            (
                "volume prune -f --filter label=com.docker.volume.anonymous",
                format!("Deleted Volumes:\n{a}\n{b}\n\nTotal reclaimed space: 1.5GB"),
            ),
        ]),
        BTreeMap::new(),
    ));

    let dry = prune(
        &env,
        &PruneOptions {
            dry_run: true,
            docker_volumes: true,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("dry docker");
    let d = dry.docker.expect("docker");
    assert_eq!(d.volumes, 2);
    assert_eq!(d.skipped, "");
    assert!(
        ran.lock()
            .expect("lock")
            .iter()
            .all(|l| !l.contains("prune"))
    );

    let res = prune(
        &env,
        &PruneOptions {
            docker_volumes: true,
            ..PruneOptions::default()
        },
        &mut Vec::new(),
    )
    .expect("docker prune");
    let d = res.docker.as_ref().expect("docker");
    assert_eq!(d.volumes, 2);
    assert_eq!(d.reclaimed, "1.5GB");
    assert_eq!(
        ran.lock().expect("lock").last().map(String::as_str),
        Some("volume prune -f --filter label=com.docker.volume.anonymous")
    );
    assert_eq!(res.summary(), "removed 2 Docker volumes, 1.5GB");

    let none = prune(&env, &PruneOptions::default(), &mut Vec::new()).expect("not asked");
    assert!(none.docker.is_none());
    assert_eq!(none.summary(), "");
}
