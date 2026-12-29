use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use jiff::Timestamp;
use sw_land::LandError;
use sw_land::harness_build::{HARNESS_BUILT, HARNESS_TESTS_RAN, HarnessOutcome};
use sw_land::measure::{MAX_LOCK_WAIT_MS, parallel_work};
use sw_land::queue::{CheckFn, GenerateFn, Queue};
use sw_land::state::{Record, ResultKind, Tier, read_records};
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, run_captured};
use tempfile::TempDir;

struct Fixture {
    _tmp: TempDir,
    root: PathBuf,
    primary: PathBuf,
    global_cfg: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonicalize");
        let global_cfg = root.join("gitconfig");
        write_atomic(&global_cfg, b"", 0o600, 0o700).expect("gitconfig");
        let primary = root.join("primary");
        let f = Self {
            _tmp: tmp,
            root,
            primary,
            global_cfg,
        };
        f.git(&f.root, &["init", "-q", "-b", "main", "primary"]);
        f.commit_files(&f.primary, "chore: initial", &[("a.txt", "a\n")]);
        f
    }

    fn git(&self, dir: &Path, args: &[&str]) -> String {
        let spec = CommandSpec::new("git")
            .cwd(dir)
            .args(args.iter().copied())
            .env("GIT_CONFIG_GLOBAL", &self.global_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.com");
        let out = run_captured(&spec).expect("git");
        assert!(out.success, "git {args:?} failed: {}", out.stderr_trimmed());
        out.stdout_trimmed().expect("utf8")
    }

    fn write_files(&self, dir: &Path, files: &[(&str, &str)]) {
        for (rel, content) in files {
            let full = dir.join(rel);
            write_atomic(&full, content.as_bytes(), 0o644, 0o755).expect("write");
        }
    }

    fn commit_files(&self, dir: &Path, msg: &str, files: &[(&str, &str)]) -> String {
        self.write_files(dir, files);
        self.git(dir, &["add", "-A"]);
        self.git(dir, &["commit", "-q", "-m", msg]);
        self.git(dir, &["rev-parse", "HEAD"])
    }

    fn branch_with(&self, name: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = self.root.join(name);
        self.git(
            &self.primary,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                name,
                dir.to_str().expect("utf8"),
                "main",
            ],
        );
        self.commit_files(&dir, &format!("feat: {name}"), files);
        dir
    }

    fn state_dir(&self) -> PathBuf {
        self.primary.join(".git").join("somewhere")
    }

    fn records(&self) -> Vec<Record> {
        let mut warn = Vec::new();
        read_records(&self.state_dir().join("lands.jsonl"), &mut warn).expect("read records")
    }
}

fn noop_check(
    _dir: &Path,
    _tier: Tier,
    _out: &mut dyn Write,
    _cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), LandError> {
    Ok(())
}

fn noop_gen(
    _dir: &Path,
    _out: &mut dyn Write,
    _cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), LandError> {
    Ok(())
}

#[test]
fn land_rebases_fast_forwards_main_and_records_jsonl() {
    let f = Fixture::new();
    let dir = f.branch_with("feature-1", &[("feat.txt", "feat\n")]);
    f.commit_files(&f.primary, "docs: advance main", &[("main.txt", "main\n")]);
    let main_before = f.git(&f.primary, &["rev-parse", "main"]);

    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check as CheckFn<'_>;
    q.generate = &noop_gen as GenerateFn<'_>;
    q.harness = None;
    q.lane_check = None;
    q.ratchet = None;

    let rec = q.land("feature-1", Tier::Smoke).expect("land");
    assert_eq!(rec.result, ResultKind::Landed);
    assert_eq!(rec.base, main_before);
    assert_eq!(rec.checks, "ran");
    assert_eq!(rec.tier_asked, Some(Tier::Smoke));
    assert_eq!(rec.tier_run, Some(Tier::Smoke));
    assert_eq!(rec.commits.len(), 1);
    assert_eq!(f.git(&f.primary, &["rev-parse", "main"]), rec.head);
    assert_eq!(f.git(&dir, &["rev-parse", "HEAD"]), rec.head);

    let recs = f.records();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].branch, "feature-1");
    assert_eq!(recs[0].result, ResultKind::Landed);
}

#[test]
fn land_refuses_main_and_empty_branch_and_records_it() {
    let f = Fixture::new();
    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.lane_check = None;
    q.ratchet = None;

    assert!(q.land("main", Tier::Smoke).is_err());
    assert!(q.land("", Tier::Smoke).is_err());
    let recs = f.records();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].result, ResultKind::Refused);
    assert_eq!(recs[1].result, ResultKind::Refused);
}

#[test]
fn cached_targeted_pass_covers_smoke() {
    let f = Fixture::new();
    let _dir = f.branch_with("cached-b", &[("c.txt", "c\n")]);
    let calls = AtomicUsize::new(0);
    let counting = |_: &Path, _: Tier, _: &mut dyn Write, _: Option<&Arc<AtomicBool>>| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };

    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &counting;
    q.generate = &noop_gen;
    q.harness = None;
    q.lane_check = None;
    q.ratchet = None;

    let checked = q.check("cached-b", Tier::Targeted).expect("check");
    assert_eq!(checked.checks, "ran");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let landed = q.land("cached-b", Tier::Smoke).expect("land");
    assert_eq!(landed.checks, "cached");
    assert_eq!(landed.tier_asked, Some(Tier::Smoke));
    assert_eq!(landed.tier_run, Some(Tier::Targeted));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn branch_changed_during_check_is_left_alone() {
    let f = Fixture::new();
    let dir = f.branch_with("mutate-me", &[("k.txt", "k\n")]);
    let main_before = f.git(&f.primary, &["rev-parse", "main"]);
    let mutating_check = |wt: &Path, _: Tier, _: &mut dyn Write, _: Option<&Arc<AtomicBool>>| {
        write_atomic(&wt.join("a.txt"), b"edited during check\n", 0o644, 0o755).expect("write");
        Ok(())
    };

    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &mutating_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.lane_check = None;
    q.ratchet = None;

    let err = q.land("mutate-me", Tier::Smoke).expect_err("mutated");
    assert!(err.to_string().contains("a.txt"));
    assert_eq!(f.git(&f.primary, &["rev-parse", "main"]), main_before);
    assert_eq!(
        fs::read_to_string(dir.join("a.txt")).expect("read"),
        "edited during check\n"
    );
    let recs = f.records();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].result, ResultKind::ChangedDuringCheck);
}

#[test]
fn handwritten_commit_with_generated_trailer_is_refused() {
    let f = Fixture::new();
    let dir = f.branch_with("bad-trailer", &[("work.txt", "work\n")]);
    f.write_files(&dir, &[("extra.txt", "x\n")]);
    f.git(&dir, &["add", "extra.txt"]);
    f.git(
        &dir,
        &[
            "commit",
            "-q",
            "-m",
            "feat: work\n\nSw-Generated: registers",
        ],
    );
    let tip = f.git(&dir, &["rev-parse", "HEAD"]);

    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.lane_check = None;
    q.ratchet = None;

    let err = q.land("bad-trailer", Tier::Smoke).expect_err("refused");
    assert!(err.to_string().contains("extra.txt"));
    assert_eq!(f.git(&dir, &["rev-parse", "HEAD"]), tip);
    assert_eq!(f.records()[0].result, ResultKind::Refused);
}

#[test]
fn conflict_restores_branch_to_original_tip() {
    let f = Fixture::new();
    let dir = f.branch_with("conflict-b", &[("a.txt", "branch\n")]);
    let orig = f.git(&dir, &["rev-parse", "HEAD"]);
    f.commit_files(&f.primary, "main edit", &[("a.txt", "main\n")]);

    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.lane_check = None;
    q.ratchet = None;

    let err = q.land("conflict-b", Tier::Smoke).expect_err("conflict");
    assert!(err.to_string().contains("rebase on main"));
    assert_eq!(f.git(&dir, &["rev-parse", "HEAD"]), orig);
    assert_eq!(f.records()[0].result, ResultKind::Conflict);
}

#[test]
fn primary_dirty_fails_without_losing_changes() {
    let f = Fixture::new();
    let dir = f.branch_with("dirty-main", &[("a.txt", "from branch\n")]);
    let orig = f.git(&dir, &["rev-parse", "HEAD"]);
    f.write_files(&f.primary, &[("a.txt", "uncommitted on main\n")]);

    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.lane_check = None;
    q.ratchet = None;

    let err = q
        .land("dirty-main", Tier::Smoke)
        .expect_err("primary dirty");
    assert!(err.to_string().contains("a.txt"));
    assert_eq!(f.git(&dir, &["rev-parse", "HEAD"]), orig);
    assert_eq!(f.records()[0].result, ResultKind::PrimaryDirty);
}

#[test]
fn post_land_harness_failure_keeps_land_landed() {
    let f = Fixture::new();
    f.branch_with("h-fail", &[("h.txt", "h\n")]);
    let failing_harness = |_: &Path, _: &str, _: &mut dyn Write, _: Option<&Arc<AtomicBool>>| {
        Err(LandError::Message("boom".to_owned()))
    };
    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = Some(&failing_harness);
    q.lane_check = None;
    q.ratchet = None;

    let rec = q.land("h-fail", Tier::Smoke).expect("still landed");
    assert_eq!(rec.result, ResultKind::Landed);
    let recs = f.records();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].result, ResultKind::Landed);
    assert_eq!(recs[1].result, ResultKind::Harness);
    assert!(recs[1].detail.contains("boom"));
}

#[test]
fn post_land_harness_success_records_outcome() {
    let f = Fixture::new();
    f.branch_with("h-ok", &[("h.txt", "h\n")]);
    let ok_harness = |_: &Path, _: &str, _: &mut dyn Write, _: Option<&Arc<AtomicBool>>| {
        Ok(HarnessOutcome {
            key: "a".repeat(64),
            result: HARNESS_BUILT.to_owned(),
            tests: "b".repeat(64),
            tests_result: HARNESS_TESTS_RAN.to_owned(),
            ms: 120,
            wait_ms: 5,
            build_ms: 80,
            tests_ms: 35,
        })
    };
    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = Some(&ok_harness);
    q.lane_check = None;
    q.ratchet = None;

    q.land("h-ok", Tier::Smoke).expect("landed");
    let recs = f.records();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[1].result, ResultKind::Harness);
    let h = recs[1].harness.as_ref().expect("harness outcome");
    assert_eq!(h.result, HARNESS_BUILT);
    assert_eq!(h.tests_result, HARNESS_TESTS_RAN);
    assert_eq!(h.ms, 120);
}

#[test]
fn cut_line_in_lands_jsonl_is_skipped_with_warning() {
    let f = Fixture::new();
    f.branch_with("cut", &[("k.txt", "k\n")]);
    let state = f.state_dir();
    fs::create_dir_all(&state).expect("mkdir");
    let partial = "{\"at\":\"2026-11-17T00:00:00Z\",\"branch\":\"x\",\"result\":\"landed\"}\n{\"at\":\"2026-11-1";
    write_atomic(&state.join("lands.jsonl"), partial.as_bytes(), 0o644, 0o755)
        .expect("write lands");
    write_atomic(
        &state.join("passes.jsonl"),
        partial.as_bytes(),
        0o644,
        0o755,
    )
    .expect("write passes");

    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.lane_check = None;
    q.ratchet = None;

    q.land("cut", Tier::Smoke).expect("land");
    let recs = f.records();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[1].branch, "cut");
    assert_eq!(recs[1].result, ResultKind::Landed);
    let out_text = String::from_utf8(out).expect("utf8");
    assert!(out_text.contains("skipping line 2"), "out={out_text}");
}

#[test]
fn parallel_work_counts_window_agents_and_faults() {
    let end: Timestamp = "2026-12-10T12:00:00Z".parse().expect("ts");
    let inside: Timestamp = "2026-12-10T01:00:00Z".parse().expect("ts");
    let outside: Timestamp = "2026-12-09T12:00:00Z".parse().expect("ts");

    let mut r1 = Record::new(inside, "b1", Some(Tier::Smoke));
    r1.result = ResultKind::Landed;
    r1.worktree = "wt-1".to_owned();
    r1.commits = vec!["abc".to_owned()];

    let mut r2 = Record::new(inside, "b2", Some(Tier::Smoke));
    r2.result = ResultKind::Landed;
    r2.worktree = "wt-2".to_owned();
    r2.commits = vec!["def".to_owned()];
    r2.lock_wait_ms = MAX_LOCK_WAIT_MS + 1;

    let mut r3 = Record::new(inside, "b3", Some(Tier::Smoke));
    r3.result = ResultKind::Recovered;
    r3.unrestored = true;

    let mut r4 = Record::new(outside, "old", Some(Tier::Smoke));
    r4.result = ResultKind::ChangedDuringCheck;

    let m = parallel_work(&[r1, r2, r3, r4], end);
    assert_eq!(m.agents, 2);
    assert_eq!(m.lands, 2);
    assert_eq!(m.faults, 2);

    let empty = parallel_work(&[], end);
    assert_eq!(empty.agents, 1);
    assert_eq!(empty.lands, 0);
    assert_eq!(empty.faults, 0);
}

#[test]
fn check_surfaces_restore_error_alongside_check_failure() {
    let f = Fixture::new();
    let dir = f.branch_with("restore-err", &[("r.txt", "r\n")]);
    let git_dir = PathBuf::from(f.git(&dir, &["rev-parse", "--absolute-git-dir"]));
    let failing_check = |_: &Path, _: Tier, _: &mut dyn Write, _: Option<&Arc<AtomicBool>>| {
        // Create an incomplete rebase-merge dir so restore's `git rebase --abort` fails.
        fs::create_dir_all(git_dir.join("rebase-merge")).expect("mkdir rebase-merge");
        Err(LandError::Message("check boom".to_owned()))
    };

    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &failing_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.lane_check = None;
    q.ratchet = None;

    let err = q
        .check("restore-err", Tier::Smoke)
        .expect_err("should fail");
    let msg = err.to_string();
    assert!(msg.contains("check boom"), "msg={msg}");
    assert!(msg.contains("rebase"), "msg={msg}");
    let _ = fs::remove_dir_all(git_dir.join("rebase-merge"));
}
