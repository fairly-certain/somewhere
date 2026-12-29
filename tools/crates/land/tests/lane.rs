use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use sw_land::LandError;
use sw_land::lane::LaneVerdict;
use sw_land::queue::Queue;
use sw_land::state::{ResultKind, Tier, read_records};
use sw_lane::Need;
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
        let dir = self.root.join(name.replace('/', "_"));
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
fn non_lane_and_orchestrator_branches_skip_lane_check() {
    let f = Fixture::new();
    f.branch_with("lane/orchestrator/fix", &[("x.txt", "x\n")]);
    let fail_lane =
        |_: &Path, _: &Path, _: &str, _: &str, _: &mut dyn Write, _: Option<&Arc<AtomicBool>>| {
            Err(LandError::Message("should not run".to_owned()))
        };
    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.ratchet = None;
    q.lane_check = Some(&fail_lane);

    let rec = q.land("lane/orchestrator/fix", Tier::Smoke).expect("land");
    assert_eq!(rec.result, ResultKind::Landed);
    assert!(rec.not_lane_checked.contains("orchestrator"));
}

#[test]
fn lane_ratchet_map_and_unowned_refusals_cannot_be_bypassed() {
    let f = Fixture::new();
    let _dir = f.branch_with("lane/core/feat", &[("f.txt", "f\n")]);
    let verdicts = [
        LaneVerdict {
            code: 1,
            passed: false,
            lane: "core".to_owned(),
            ratchet: vec!["loosened foo".to_owned()],
            ..LaneVerdict::default()
        },
        LaneVerdict {
            code: 1,
            passed: false,
            lane: "core".to_owned(),
            map: vec!["lanes.toml".to_owned()],
            ..LaneVerdict::default()
        },
        LaneVerdict {
            code: 1,
            passed: false,
            lane: "core".to_owned(),
            unowned: vec!["bad name.txt".to_owned()],
            ..LaneVerdict::default()
        },
    ];
    for v in verdicts {
        let checker = |_: &Path,
                       _: &Path,
                       _: &str,
                       _: &str,
                       _: &mut dyn Write,
                       _: Option<&Arc<AtomicBool>>| { Ok(v.clone()) };
        let mut out = Vec::new();
        let mut q = Queue::new(f.primary.clone(), &mut out);
        q.checks = &noop_check;
        q.generate = &noop_gen;
        q.harness = None;
        q.ratchet = None;
        q.lane_check = Some(&checker);

        let err = q.land("lane/core/feat", Tier::Smoke).expect_err("refused");
        assert!(err.to_string().contains("core"));
    }
    let mut warn = Vec::new();
    let recs = read_records(&f.state_dir().join("lands.jsonl"), &mut warn).expect("records");
    assert_eq!(recs.len(), 3);
    assert!(recs.iter().all(|r| r.result == ResultKind::LaneRefused));
}

#[test]
fn lane_refusal_writes_need_list_for_grant() {
    let f = Fixture::new();
    let _dir = f.branch_with("lane/core/need", &[("outside.txt", "o\n")]);
    let checker =
        |_: &Path, _: &Path, _: &str, _: &str, _: &mut dyn Write, _: Option<&Arc<AtomicBool>>| {
            Ok(LaneVerdict {
                code: 1,
                passed: false,
                lane: "core".to_owned(),
                refused: vec!["outside.txt".to_owned()],
                needs: vec![Need {
                    path: "go.mod".to_owned(),
                    owner: String::new(),
                    why: "shared".to_owned(),
                }],
                ..LaneVerdict::default()
            })
        };
    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.ratchet = None;
    q.lane_check = Some(&checker);

    let err = q.land("lane/core/need", Tier::Smoke).expect_err("refused");
    assert!(err.to_string().contains("make lane-grant NEED="));
    let needs_dir = f.state_dir().join("lane-needs");
    assert!(needs_dir.is_dir());
    let count = fs::read_dir(needs_dir).expect("read_dir").count();
    assert_eq!(count, 1);
}

#[test]
fn lane_check_disagreement_with_sw_lane_file_is_refused() {
    let f = Fixture::new();
    let dir = f.branch_with("lane/core/mismatch", &[("c.txt", "c\n")]);
    let git_dir = f.git(&dir, &["rev-parse", "--absolute-git-dir"]);
    write_atomic(&Path::new(&git_dir).join("sw-lane"), b"cli\n", 0o644, 0o755).expect("sw-lane");

    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.ratchet = None;
    q.lane_check = None;

    let err = q
        .land("lane/core/mismatch", Tier::Smoke)
        .expect_err("mismatch");
    assert!(err.to_string().contains("refuses a disagreement"));
}

#[test]
fn lane_check_exit_3_records_lane_error() {
    let f = Fixture::new();
    f.branch_with("lane/core/err3", &[("c.txt", "c\n")]);
    let checker =
        |_: &Path, _: &Path, _: &str, _: &str, _: &mut dyn Write, _: Option<&Arc<AtomicBool>>| {
            Ok(LaneVerdict {
                code: 3,
                passed: false,
                error: "corrupt map".to_owned(),
                ..LaneVerdict::default()
            })
        };
    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.ratchet = None;
    q.lane_check = Some(&checker);

    let err = q
        .land("lane/core/err3", Tier::Smoke)
        .expect_err("lane-error");
    assert!(err.to_string().contains("corrupt map"));
    let mut warn = Vec::new();
    let recs = read_records(&f.state_dir().join("lands.jsonl"), &mut warn).expect("records");
    assert_eq!(recs[0].result, ResultKind::LaneError);
}
