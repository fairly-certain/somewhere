//! Ported unit tests for `sw-checks` CLI, executor, toolcache, and tracer.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use sw_checks::ci::CIScope;
use sw_checks::cli::{ratchet_preflight, write_outputs};
use sw_checks::collect::{base_ref, changed_files, output};
use sw_checks::exec::{execute, run_step_command};
use sw_checks::tier::{Group, Step, Tier};
use sw_checks::toolcache::{
    GOLANGCI_LINT_PKG_PREFIX, ensure_golangci_lint, is_executable_file, resolve_cached_tool_args,
};
use sw_checks::trace::Tracer;
use sw_tools_core::process::{CommandSpec, run_captured};
use sw_tools_core::time::monotonic_elapsed;

fn git_in(dir: &Path, args: &[&str]) -> String {
    let spec = CommandSpec::new("git")
        .cwd(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .args(args.iter().copied());
    let out = run_captured(&spec).expect("run git");
    assert!(
        out.success,
        "git {:?} failed: {}",
        args,
        out.stderr_trimmed()
    );
    out.stdout_trimmed().expect("utf8")
}

fn mk_step(group: Group, name: &str, critical: bool) -> Step {
    Step {
        group,
        why: format!("the {name} step"),
        args: vec![name.to_owned()],
        critical,
        chain: String::new(),
        concurrent: false,
        dir: String::new(),
        env: Vec::new(),
    }
}

fn mk_conc_step(group: Group, name: &str, critical: bool, chain: &str) -> Step {
    Step {
        group,
        why: format!("the {name} step"),
        args: vec![name.to_owned()],
        critical,
        chain: chain.to_owned(),
        concurrent: true,
        dir: String::new(),
        env: Vec::new(),
    }
}

#[test]
fn rename_changes_both_paths() {
    let root = tempfile::tempdir().expect("tempdir");
    let repo = root.path().join("repo");
    git_in(
        root.path(),
        &["init", "-q", "-b", "main", repo.to_str().unwrap()],
    );
    let asset = repo.join("clients/assets/provision/docs");
    std::fs::create_dir_all(&asset).expect("mkdir");
    sw_tools_core::atomic::write_atomic(
        &asset.join("deployment.md"),
        "A document the provisioning bundle embeds.\n"
            .repeat(20)
            .as_bytes(),
        0o600,
        0o750,
    )
    .expect("write");
    git_in(&repo, &["add", "."]);
    git_in(&repo, &["commit", "-q", "-m", "first"]);
    let base = git_in(&repo, &["rev-parse", "HEAD"]);
    std::fs::create_dir_all(repo.join("docs/moved")).expect("mkdir");
    git_in(
        &repo,
        &[
            "mv",
            "clients/assets/provision/docs/deployment.md",
            "docs/moved/x.md",
        ],
    );

    let want = vec![
        "clients/assets/provision/docs/deployment.md".to_owned(),
        "docs/moved/x.md".to_owned(),
    ];
    let tracer = Tracer::disabled();
    for stage in ["staged", "committed"] {
        if stage == "committed" {
            git_in(&repo, &["commit", "-q", "-m", "move"]);
        }
        let changed = changed_files(&repo, &base, &tracer).expect("changed");
        assert_eq!(changed, want, "stage={stage}");
        let scope = sw_checks::choose_ci(&sw_checks::Inputs {
            changed,
            ..Default::default()
        });
        assert!(scope.code, "stage={stage}");
    }
}

#[test]
fn base_ref_respects_flag_lane_and_origin_main() {
    let root = tempfile::tempdir().expect("tempdir");
    let primary = root.path().join("primary");
    git_in(
        root.path(),
        &["init", "-q", "-b", "main", primary.to_str().unwrap()],
    );
    git_in(&primary, &["commit", "-q", "--allow-empty", "-m", "first"]);
    let lane = root.path().join("lane");
    git_in(
        &primary,
        &["worktree", "add", "-q", "-b", "k", lane.to_str().unwrap()],
    );
    let plain = root.path().join("plain");
    git_in(
        &primary,
        &["worktree", "add", "-q", "-b", "p", plain.to_str().unwrap()],
    );
    let lane_git_dir = git_in(&lane, &["rev-parse", "--absolute-git-dir"]);
    sw_tools_core::atomic::write_atomic(
        &Path::new(&lane_git_dir).join("sw-lane"),
        b"core\n",
        0o600,
        0o750,
    )
    .expect("write");

    let tracer = Tracer::disabled();
    assert_eq!(base_ref(&primary, "", &tracer).unwrap().0, "main");
    let (r, why) = base_ref(&lane, "", &tracer).unwrap();
    assert_eq!(r, "main");
    assert!(why.contains("the local main, as this worktree has a sw-lane file"));
    assert_eq!(base_ref(&lane, "HEAD~0", &tracer).unwrap().0, "HEAD~0");

    git_in(
        &primary,
        &["update-ref", "refs/remotes/origin/main", "HEAD"],
    );
    assert_eq!(base_ref(&primary, "", &tracer).unwrap().0, "origin/main");
    assert_eq!(base_ref(&plain, "", &tracer).unwrap().0, "origin/main");
    assert_eq!(base_ref(&lane, "", &tracer).unwrap().0, "main");
}

#[test]
fn critical_failure_stops_other_group_and_skips_rest() {
    let go_started = Arc::new(AtomicBool::new(false));
    let ran = Mutex::new(Vec::<String>::new());
    let steps = vec![
        mk_step(Group::First, "typos", false),
        mk_step(Group::Rust, "cargo-check", true),
        mk_step(Group::Rust, "cargo-test", false),
        mk_step(Group::Go, "go-test", false),
        mk_step(Group::Go, "go-lint", false),
        mk_step(Group::Last, "swd-rust", false),
    ];
    let mut out = Vec::new();
    let passed = execute(
        Tier::Smoke,
        &steps,
        &mut out,
        Arc::new(AtomicBool::new(false)),
        &|cancel, step, _w| {
            ran.lock().unwrap().push(step.args[0].clone());
            match step.args[0].as_str() {
                "cargo-check" => {
                    while !go_started.load(Ordering::Acquire) {
                        std::hint::spin_loop();
                    }
                    Err("exit status 1".to_owned())
                }
                "go-test" => {
                    go_started.store(true, Ordering::Release);
                    while !cancel.load(Ordering::Acquire) {
                        std::hint::spin_loop();
                    }
                    Err("interrupted".to_owned())
                }
                _ => Ok(()),
            }
        },
    );
    assert!(!passed);
    let ran_list = ran.into_inner().unwrap();
    for skipped in ["cargo-test", "go-lint", "swd-rust"] {
        assert!(
            !ran_list.contains(&skipped.to_owned()),
            "{skipped} ran unexpectedly"
        );
    }
    let text = String::from_utf8(out).unwrap();
    for want in [
        "smoke: [2/6 rust] failed in",
        "smoke: [4/6 go] stopped in",
        "smoke: the critical step [2/6 rust] failed after",
        "smoke: [2/6 rust] failed, critical: the cargo-check step: cargo-check",
        "smoke: [3/6 rust] not run: the cargo-test step: cargo-test",
        "smoke: [4/6 go] stopped: the go-test step: go-test",
        "smoke: [5/6 go] not run",
        "smoke: [6/6 last] not run",
    ] {
        assert!(text.contains(want), "missing {want:?} in:\n{text}");
    }
}

#[test]
fn collected_failure_continues_and_chains_skip_later_steps() {
    let ran = Mutex::new(Vec::<String>::new());
    let steps = vec![
        mk_step(Group::Rust, "clippy", false),
        mk_step(Group::Rust, "cargo-test", false),
        mk_step(Group::Go, "go-test", false),
        mk_step(Group::Last, "swd-rust", false),
    ];
    let mut out = Vec::new();
    let ok = execute(
        Tier::Smoke,
        &steps,
        &mut out,
        Arc::new(AtomicBool::new(false)),
        &|_cancel, step, w| {
            ran.lock().unwrap().push(step.args[0].clone());
            if step.args[0] == "clippy" {
                let _ = writeln!(w, "warning: needless borrow");
                return Err("exit status 1".to_owned());
            }
            Ok(())
        },
    );
    assert!(!ok);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("warning: needless borrow"));
    assert!(!text.contains("not run"));

    let mut chained = mk_step(Group::Last, "rm", false);
    chained.chain = "scorecard".into();
    let mut c_eval = mk_step(Group::Last, "eval", false);
    c_eval.chain = "scorecard".into();
    let mut c_desc = mk_step(Group::Last, "descriptors", false);
    c_desc.chain = "scorecard".into();
    let mut c_chk = mk_step(Group::Last, "check", false);
    c_chk.chain = "scorecard".into();
    let steps2 = vec![
        chained,
        c_eval,
        mk_step(Group::Last, "doc-links", false),
        c_desc,
        c_chk,
    ];
    let ran2 = Mutex::new(Vec::<String>::new());
    let mut out2 = Vec::new();
    let ok2 = execute(
        Tier::Targeted,
        &steps2,
        &mut out2,
        Arc::new(AtomicBool::new(false)),
        &|_cancel, step, _w| {
            ran2.lock().unwrap().push(step.args[0].clone());
            if step.args[0] == "eval" {
                Err("exit status 1".to_owned())
            } else {
                Ok(())
            }
        },
    );
    assert!(!ok2);
    let ran_list = ran2.into_inner().unwrap();
    assert_eq!(ran_list, vec!["rm", "eval", "doc-links"]);
    assert!(
        String::from_utf8(out2)
            .unwrap()
            .contains("targeted: [5/5 last] skipped, an earlier step of its chain did not pass")
    );
}

#[test]
fn concurrent_output_does_not_interleave_and_solo_streams() {
    let barrier = Barrier::new(2);
    let mut out = Vec::new();
    let ok = execute(
        Tier::Smoke,
        &[
            mk_step(Group::Rust, "rust", false),
            mk_step(Group::Go, "go", false),
        ],
        &mut out,
        Arc::new(AtomicBool::new(false)),
        &|_cancel, step, w| {
            barrier.wait();
            let tag = if step.args[0] == "rust" { "R" } else { "G" };
            for i in 0..100 {
                let _ = writeln!(w, "{tag} {i}");
            }
            Ok(())
        },
    );
    assert!(ok);
    let text = String::from_utf8(out).unwrap();
    let mut tags = Vec::new();
    for line in text.lines() {
        if line.starts_with("R ") || line.starts_with("G ") {
            let t = &line[..1];
            if tags.last().copied() != Some(t) {
                tags.push(t);
            }
        }
    }
    assert_eq!(tags.len(), 2);

    let mut alone = Vec::new();
    assert!(execute(
        Tier::Smoke,
        &[mk_step(Group::First, "typos", false)],
        &mut alone,
        Arc::new(AtomicBool::new(false)),
        &|_cancel, _step, w| {
            let _ = writeln!(w, "output");
            Ok(())
        },
    ));
    assert!(
        String::from_utf8(alone)
            .unwrap()
            .contains("smoke: [1/1 first] typos\noutput\nsmoke: [1/1 first] passed in")
    );
}

#[test]
fn concurrent_batch_respects_chains_and_critical_barriers() {
    let barrier = Barrier::new(2);
    let order = Mutex::new(Vec::<String>::new());
    let steps = vec![
        mk_conc_step(Group::Go, "go-vet", false, ""),
        mk_conc_step(Group::Go, "go-test", false, ""),
        mk_conc_step(Group::Go, "lint-1", false, "lint"),
        mk_conc_step(Group::Go, "lint-2", false, "lint"),
    ];
    let mut out = Vec::new();
    let ok = execute(
        Tier::Smoke,
        &steps,
        &mut out,
        Arc::new(AtomicBool::new(false)),
        &|_cancel, step, w| match step.args[0].as_str() {
            "go-vet" | "go-test" => {
                barrier.wait();
                let tag = if step.args[0] == "go-vet" { "V" } else { "T" };
                for i in 0..30 {
                    let _ = writeln!(w, "{tag} {i}");
                }
                Ok(())
            }
            "lint-1" => {
                order.lock().unwrap().push("lint-1".into());
                Err("exit status 1".to_owned())
            }
            "lint-2" => {
                order.lock().unwrap().push("lint-2".into());
                Ok(())
            }
            _ => Ok(()),
        },
    );
    assert!(!ok);
    assert_eq!(order.into_inner().unwrap(), vec!["lint-1"]);

    let sibling_started = Arc::new(AtomicBool::new(false));
    let ran = Mutex::new(Vec::<String>::new());
    let steps2 = vec![
        mk_conc_step(Group::Go, "build-cli", true, ""),
        mk_conc_step(Group::Go, "build-runtime", true, ""),
        mk_conc_step(Group::Go, "go-vet", false, ""),
    ];
    let mut out2 = Vec::new();
    let ok2 = execute(
        Tier::Smoke,
        &steps2,
        &mut out2,
        Arc::new(AtomicBool::new(false)),
        &|cancel, step, _w| {
            ran.lock().unwrap().push(step.args[0].clone());
            match step.args[0].as_str() {
                "build-cli" => {
                    while !sibling_started.load(Ordering::Acquire) {
                        std::hint::spin_loop();
                    }
                    Err("exit status 1".to_owned())
                }
                "build-runtime" => {
                    sibling_started.store(true, Ordering::Release);
                    while !cancel.load(Ordering::Acquire) {
                        std::hint::spin_loop();
                    }
                    Err("interrupted".to_owned())
                }
                _ => Ok(()),
            }
        },
    );
    assert!(!ok2);
    assert!(!ran.into_inner().unwrap().contains(&"go-vet".to_owned()));
}

#[test]
fn output_without_newline_ends_its_block() {
    let mut out = Vec::new();
    let ok = execute(
        Tier::Smoke,
        &[
            mk_step(Group::Rust, "a", false),
            mk_step(Group::Go, "b", false),
            mk_step(Group::Last, "a", false),
        ],
        &mut out,
        Arc::new(AtomicBool::new(false)),
        &|_cancel, _step, w| {
            let _ = write!(w, "no newline");
            Ok(())
        },
    );
    assert!(ok);
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.matches("no newline\n").count(), 3);
}

#[test]
fn write_outputs_and_flag_validation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("github_output");
    sw_tools_core::atomic::write_atomic(&file, b"earlier=1\n", 0o600, 0o750).expect("write");
    let mut out = Vec::new();
    let scope = CIScope {
        code: true,
        mac: false,
        why: vec!["code=true: a.go".into(), "mac=false: nothing".into()],
    };
    write_outputs(&file, &scope, &mut out).expect("write_outputs");
    assert_eq!(
        std::fs::read_to_string(&file).expect("read"),
        "earlier=1\ncode=true\nmac=false\n"
    );
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("ci: code=true: a.go")
    );

    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let args = vec![
        "smoke".into(),
        "--outputs".into(),
        file.to_string_lossy().into_owned(),
    ];
    let err = sw_checks::run_cli(&args, &mut stdin, &mut stdout, &mut stderr).unwrap_err();
    assert!(err.to_string().contains("--outputs needs --plan"));
}

#[test]
fn toolcache_caches_and_ignores_unsafe_versions() {
    let cache = tempfile::tempdir().expect("cache");
    let calls = AtomicUsize::new(0);
    let install = |_pkg: &str, gobin: &Path| -> Result<(), String> {
        calls.fetch_add(1, Ordering::Relaxed);
        let p = gobin.join("golangci-lint");
        sw_tools_core::atomic::write_atomic(&p, b"#!/bin/sh\necho ok\n", 0o750, 0o750)
            .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o750))
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    };
    let first = ensure_golangci_lint(cache.path(), "v2.13.2", &install).expect("first");
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(is_executable_file(&first));
    let second = ensure_golangci_lint(cache.path(), "v2.13.2", &install).expect("second");
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(first, second);

    let root = tempfile::tempdir().expect("root");
    for args in [
        vec!["go", "test", "./..."],
        vec!["go", "run", "example.com/other@v1.0.0"],
        vec!["go", "run", &format!("{GOLANGCI_LINT_PKG_PREFIX}../evil")],
        vec!["go", "run", &format!("{GOLANGCI_LINT_PKG_PREFIX}v2;rm")],
    ] {
        let owned: Vec<String> = args.into_iter().map(str::to_owned).collect();
        assert_eq!(resolve_cached_tool_args(root.path(), "", &owned), owned);
    }
}

#[test]
fn trace_emits_only_when_enabled() {
    let dir = tempfile::tempdir().expect("tempdir");
    for on in [false, true] {
        let mut buf = Vec::new();
        {
            let tracer = Tracer::new(on, &mut buf);
            let step = Step {
                group: Group::Go,
                dir: "cli".into(),
                args: vec!["go".into(), "vet".into(), "./...".into()],
                why: String::new(),
                env: Vec::new(),
                critical: false,
                chain: String::new(),
                concurrent: false,
            };
            tracer.since(
                &format!("step {}: {}", step.group, step.command()),
                monotonic_elapsed(),
            );
            let _ = output(dir.path(), "git", &["--version"], &tracer).expect("git --version");
        }
        let got = String::from_utf8(buf).unwrap();
        if !on {
            assert!(got.is_empty(), "unexpected trace: {got}");
        } else {
            assert!(got.contains("ms: step go: (cd cli && go vet ./...)"));
            assert!(got.contains("ms: run git --version"));
        }
    }
}

#[test]
fn run_step_command_executes_real_command() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tracer = Tracer::disabled();
    let cancel = Arc::new(AtomicBool::new(false));
    let step = Step {
        group: Group::First,
        why: "echo".into(),
        args: vec!["sh".into(), "-c".into(), "printf 'hi\\n'".into()],
        dir: String::new(),
        env: Vec::new(),
        critical: false,
        chain: String::new(),
        concurrent: false,
    };
    let mut out = Vec::new();
    run_step_command(dir.path(), &tracer, &cancel, &step, &mut out).expect("run");
    assert_eq!(String::from_utf8(out).unwrap(), "hi\n");
}

#[test]
fn ratchet_preflight_skips_plan_and_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tracer = Tracer::disabled();
    let mut out = Vec::new();
    ratchet_preflight(Tier::Check, false, dir.path(), "abc", &mut out, &tracer).expect("check");
    ratchet_preflight(Tier::Smoke, true, dir.path(), "abc", &mut out, &tracer).expect("plan");
    ratchet_preflight(Tier::Smoke, false, dir.path(), "", &mut out, &tracer).expect("empty base");
}

#[test]
fn host_goos_maps_macos_to_darwin_and_darwin_plan_excludes_guestd_and_cross_compiles_linux() {
    use sw_checks::tier::{Crate, Package};
    use sw_checks::{Inputs, choose, host_goos};

    assert_eq!(host_goos("macos"), "darwin");
    assert_eq!(host_goos("linux"), "linux");
    assert_eq!(host_goos("windows"), "windows");

    let crates = vec![
        Crate {
            name: "sw-guestd".to_owned(),
            dir: "daemon/sw-guestd".to_owned(),
            deps: Vec::new(),
            dev_deps: Vec::new(),
            lib: false,
            features: Vec::new(),
            tests: Vec::new(),
        },
        Crate {
            name: "sw-core".to_owned(),
            dir: "core/sw-core".to_owned(),
            deps: Vec::new(),
            dev_deps: Vec::new(),
            lib: true,
            features: Vec::new(),
            tests: Vec::new(),
        },
    ];
    let packages = vec![Package {
        dir: "runtime/internal/foo".to_owned(),
        path: "github.com/fairly-certain/somewhere/runtime/internal/foo".to_owned(),
        imports: Vec::new(),
        deps: Vec::new(),
    }];
    let darwin_plan = choose(
        Tier::Targeted,
        &Inputs {
            base: "HEAD".to_owned(),
            changed: vec![
                "Cargo.toml".to_owned(),
                "daemon/sw-guestd/src/main.rs".to_owned(),
                "runtime/internal/foo/foo.go".to_owned(),
            ],
            crates,
            packages,
            goos: host_goos("macos").to_owned(),
            ..Default::default()
        },
    );
    let cmds: Vec<String> = darwin_plan.steps.iter().map(Step::command).collect();
    assert!(
        cmds.iter().any(|c| c.contains("--exclude sw-guestd")),
        "expected darwin plan to exclude sw-guestd: {cmds:?}"
    );
    assert!(
        cmds.iter().any(|c| c.contains("GOOS=linux go vet ./...")),
        "expected darwin plan to cross-compile Go for linux: {cmds:?}"
    );
    assert!(
        !cmds.iter().any(|c| c.contains("GOOS=darwin go vet")),
        "darwin plan must not cross-compile for darwin: {cmds:?}"
    );
}

#[test]
fn external_cancel_is_shared_and_wakes_semaphore_waiters() {
    use sw_checks::exec::{MAX_STEP_CONCURRENCY, execute_streaming};

    let cancel = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicUsize::new(0));
    let steps: Vec<Step> = (0..(MAX_STEP_CONCURRENCY + 2))
        .map(|i| mk_conc_step(Group::Go, &format!("s{i}"), false, ""))
        .collect();
    let cancel_trigger = Arc::clone(&cancel);
    let started_trigger = Arc::clone(&started);
    let mut out = Vec::new();
    let outcome = execute_streaming(
        Tier::Smoke,
        &steps,
        &mut out,
        Arc::clone(&cancel),
        &|flag, _step, _on_chunk| {
            // Shared flag must be the exact same Arc allocation passed by the caller.
            assert!(Arc::ptr_eq(flag, &cancel_trigger));
            let n = started_trigger.fetch_add(1, Ordering::SeqCst) + 1;
            if n == MAX_STEP_CONCURRENCY {
                cancel_trigger.store(true, Ordering::Release);
            }
            while !flag.load(Ordering::Acquire) {
                std::hint::spin_loop();
            }
            Err("interrupted".to_owned())
        },
    );
    assert!(!outcome.passed);
    assert!(!outcome.critical_failed);
    assert!(outcome.interrupted);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("smoke: interrupted after"), "out:\n{text}");
}

#[test]
fn solo_step_streams_output_live_before_exit() {
    use sw_checks::exec::{execute_streaming, run_step_command_streaming};

    let dir = tempfile::tempdir().expect("tempdir");
    let tracer = Tracer::disabled();
    let cancel = Arc::new(AtomicBool::new(false));
    let seen_chunks = AtomicUsize::new(0);
    let step = Step {
        group: Group::First,
        why: "stream".into(),
        args: vec![
            "sh".into(),
            "-c".into(),
            "printf 'chunk1\\n'; printf 'chunk2'".into(),
        ],
        dir: String::new(),
        env: Vec::new(),
        critical: false,
        chain: String::new(),
        concurrent: false,
    };

    // Direct streaming test verifies chunks arrive via callback before return.
    let collected = Mutex::new(Vec::new());
    run_step_command_streaming(dir.path(), &tracer, &cancel, &step, &|chunk| {
        seen_chunks.fetch_add(1, Ordering::SeqCst);
        collected.lock().unwrap().extend_from_slice(chunk);
    })
    .expect("run");
    assert!(seen_chunks.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        String::from_utf8(collected.into_inner().unwrap()).unwrap(),
        "chunk1\nchunk2"
    );

    // Through execute_streaming, a solo step writes trailing newline after non-newline output.
    let mut out = Vec::new();
    let outcome = execute_streaming(
        Tier::Smoke,
        &[step],
        &mut out,
        cancel,
        &|flag, s, on_chunk| run_step_command_streaming(dir.path(), &tracer, flag, s, on_chunk),
    );
    assert!(outcome.passed);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("chunk1\nchunk2\nsmoke: [1/1 first] passed in"),
        "out:\n{text}"
    );
}
