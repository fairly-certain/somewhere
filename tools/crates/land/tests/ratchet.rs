use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use sw_land::check_working_tree_ratchet;
use sw_land::queue::{CheckFn, GenerateFn, Queue};
use sw_land::ratchet::check_static_debt_ratchet;
use sw_land::state::{ResultKind, Tier, read_records};
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, run_captured};
use tempfile::TempDir;

const SAMPLE_THRESHOLDS: &str = r#"{
  "devloop.bound.rust_test.timeout@dev-loop": {"limit":1,"unit":"count","better":"lower","noise":0},
  "devloop.exempt.rust.time@dev-loop": {"limit":1,"unit":"count","better":"lower","noise":0},
  "devloop.marked.go.files@dev-loop": {"limit":2,"unit":"count","better":"lower","noise":0},
  "devloop.marked.rust.time@dev-loop": {"limit":1,"unit":"count","better":"lower","noise":0},
  "devloop.polls.go@dev-loop": {"limit":1,"unit":"count","better":"lower","noise":0},
  "quality.known_failures@dev-loop": {"limit":0,"unit":"count","better":"lower","noise":0}
}
"#;

const THRESHOLDS_REL: &str = "cli/testdata/scorecard/thresholds.json";
const KNOWN_FAILURES_REL: &str = "cli/testdata/scorecard/known-failures.json";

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
        f.commit_files(&f.primary, "chore: initial", &[("README.md", "# test\n")]);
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
}

fn noop_check(
    _dir: &Path,
    _tier: Tier,
    _out: &mut dyn std::io::Write,
    _cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(), sw_land::LandError> {
    Ok(())
}

fn noop_gen(
    _dir: &Path,
    _out: &mut dyn std::io::Write,
    _cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(), sw_land::LandError> {
    Ok(())
}

fn go_debt_files(n: usize) -> String {
    let mut s = String::from("package sample\n\nfunc run() {\n");
    for _ in 0..n {
        s.push_str("\t_ = 1 //nolint:forbidigo // debt\x28files): sample\n");
    }
    s.push_str("}\n");
    s
}

fn rust_exempt_time(n: usize) -> String {
    let mut s = String::new();
    for _ in 0..n {
        s.push_str("#[expect(clippy::disallowed_methods, reason = \"ok\x28time): sample\")]\nfn clock() {}\n");
    }
    s
}

fn rust_debt_time(n: usize) -> String {
    let mut s = String::new();
    for _ in 0..n {
        s.push_str("#[expect(clippy::disallowed_methods, reason = \"debt\x28time): sample\")]\nfn wait_real() {}\n");
    }
    s
}

fn rust_bound_timeout(n: usize) -> String {
    let mut s = String::new();
    for _ in 0..n {
        s.push_str("// ast-grep-ignore: no-real-timeout-in-test-files -- bound\x28timeout): sample\nfn bounded() {}\n");
    }
    s
}

fn go_test_polls(n: usize) -> String {
    let mut s = String::from("package sample\n\nimport \"time\"\n\nfunc poll() {\n");
    for _ in 0..n {
        s.push_str("\t_ = time.NewTicker(time.Second)\n");
    }
    s.push_str("}\n");
    s
}

#[test]
fn ratchet_passes_within_threshold_and_skips_docs_only() {
    let f = Fixture::new();
    let baseline_a = go_debt_files(1);
    f.commit_files(
        &f.primary,
        "chore: baseline",
        &[
            (THRESHOLDS_REL, SAMPLE_THRESHOLDS),
            (KNOWN_FAILURES_REL, "[]\n"),
            ("cli/pkg/a.go", &baseline_a),
        ],
    );
    let within_a = go_debt_files(2);
    f.branch_with("within-limit", &[("cli/pkg/a.go", &within_a)]);

    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check as CheckFn<'_>;
    q.generate = &noop_gen as GenerateFn<'_>;
    q.harness = None;
    q.lane_check = None;
    let rec = q
        .land("within-limit", Tier::Smoke)
        .expect("within-limit land");
    assert_eq!(rec.result, ResultKind::Landed);

    f.branch_with("docs-only", &[("docs/note.md", "# Note\n")]);
    let mut out2 = Vec::new();
    let mut q2 = Queue::new(f.primary.clone(), &mut out2);
    q2.checks = &noop_check;
    q2.generate = &noop_gen;
    q2.harness = None;
    q2.lane_check = None;
    let rec2 = q2.land("docs-only", Tier::Smoke).expect("docs-only land");
    assert_eq!(rec2.result, ResultKind::Landed);
}

#[test]
fn ratchet_refuses_strict_regressions() {
    let cases = [
        (
            "go debt files",
            vec![("cli/pkg/a.go", go_debt_files(2))],
            vec![("cli/pkg/a.go", go_debt_files(3))],
            "devloop.marked.go.files: branch 3 > limit 2 (main 2, +1)",
        ),
        (
            "rust exempt time",
            vec![("core/lib.rs", rust_exempt_time(1))],
            vec![("core/lib.rs", rust_exempt_time(2))],
            "devloop.exempt.rust.time: branch 2 > limit 1 (main 1, +1)",
        ),
        (
            "go test polls",
            vec![("cli/pkg/a_test.go", go_test_polls(1))],
            vec![("cli/pkg/a_test.go", go_test_polls(2))],
            "devloop.polls.go: branch 2 > limit 1 (main 1, +1)",
        ),
        (
            "known failures",
            vec![(
                "docs/proposals/forge/core-platform/findings/F999.md",
                "# F999\n".to_owned(),
            )],
            vec![(
                KNOWN_FAILURES_REL,
                "[{\"id\":\"devloop.polls.go@dev-loop\",\"kind\":\"metric\",\"finding\":\"F999\",\"reason\":\"test\",\"at_most\":5}]\n".to_owned(),
            )],
            "quality.known_failures: branch 1 > limit 0 (main 0, +1)",
        ),
    ];

    for (name, main_extra, branch_extra, want) in cases {
        let f = Fixture::new();
        let mut base_files: Vec<(&str, &str)> = vec![
            (THRESHOLDS_REL, SAMPLE_THRESHOLDS),
            (KNOWN_FAILURES_REL, "[]\n"),
        ];
        let main_refs: Vec<(&str, &str)> =
            main_extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
        base_files.extend(main_refs);
        f.commit_files(&f.primary, "chore: baseline", &base_files);
        let main_before = f.git(&f.primary, &["rev-parse", "main"]);

        let branch_refs: Vec<(&str, &str)> =
            branch_extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let dir = f.branch_with("regress", &branch_refs);
        let orig = f.git(&dir, &["rev-parse", "HEAD"]);

        let check_runs = std::sync::atomic::AtomicUsize::new(0);
        let counting =
            |_: &Path,
             _: Tier,
             _: &mut dyn std::io::Write,
             _: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>| {
                check_runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            };

        let mut out = Vec::new();
        let mut q = Queue::new(f.primary.clone(), &mut out);
        q.checks = &counting;
        q.generate = &noop_gen;
        q.harness = None;
        q.lane_check = None;

        let err = q.check("regress", Tier::Smoke).expect_err(name);
        assert!(err.to_string().contains(want), "{name} check err={err}");
        assert_eq!(check_runs.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(f.git(&dir, &["rev-parse", "HEAD"]), orig);

        let err2 = q.land("regress", Tier::Smoke).expect_err(name);
        assert!(err2.to_string().contains(want), "{name} land err={err2}");
        assert_eq!(check_runs.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(f.git(&f.primary, &["rev-parse", "main"]), main_before);
        assert_eq!(f.git(&dir, &["rev-parse", "HEAD"]), orig);

        let mut warn = Vec::new();
        let recs = read_records(&f.state_dir().join("lands.jsonl"), &mut warn).expect("records");
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].result, ResultKind::RatchetRefused);
        assert!(recs[0].detail.contains(want));
    }
}

#[test]
fn ratchet_ignores_preexisting_main_drift_unless_worsened() {
    let f = Fixture::new();
    let d4 = go_debt_files(4);
    f.commit_files(
        &f.primary,
        "chore: drift",
        &[
            (THRESHOLDS_REL, SAMPLE_THRESHOLDS),
            (KNOWN_FAILURES_REL, "[]\n"),
            ("cli/pkg/a.go", &d4),
        ],
    );
    f.branch_with(
        "no-new-debt",
        &[("cli/pkg/b.go", "package sample\nfunc other() {}\n")],
    );
    let mut out = Vec::new();
    let mut q = Queue::new(f.primary.clone(), &mut out);
    q.checks = &noop_check;
    q.generate = &noop_gen;
    q.harness = None;
    q.lane_check = None;
    assert_eq!(
        q.land("no-new-debt", Tier::Smoke)
            .expect("no-new-debt")
            .result,
        ResultKind::Landed
    );

    let d3 = go_debt_files(3);
    f.branch_with("burn-down", &[("cli/pkg/a.go", &d3)]);
    let mut out2 = Vec::new();
    let mut q2 = Queue::new(f.primary.clone(), &mut out2);
    q2.checks = &noop_check;
    q2.generate = &noop_gen;
    q2.harness = None;
    q2.lane_check = None;
    assert_eq!(
        q2.land("burn-down", Tier::Smoke).expect("burn-down").result,
        ResultKind::Landed
    );

    f.branch_with("worsen", &[("cli/pkg/a.go", &d4)]);
    let mut out3 = Vec::new();
    let mut q3 = Queue::new(f.primary.clone(), &mut out3);
    q3.checks = &noop_check;
    q3.generate = &noop_gen;
    q3.harness = None;
    q3.lane_check = None;
    let err = q3.land("worsen", Tier::Smoke).expect_err("worsen");
    assert!(
        err.to_string()
            .contains("devloop.marked.go.files: branch 4 > limit 2 (main 3, +1)")
    );
}

#[test]
fn working_tree_ratchet_catches_uncommitted_and_untracked_regressions() {
    let f = Fixture::new();
    let base_bound = rust_bound_timeout(1);
    let base_debt = rust_debt_time(1);
    let base = f.commit_files(
        &f.primary,
        "chore: baseline",
        &[
            (THRESHOLDS_REL, SAMPLE_THRESHOLDS),
            (KNOWN_FAILURES_REL, "[]\n"),
            ("core/tests/sample_test.rs", &base_bound),
            ("core/src/log.rs", &base_debt),
        ],
    );
    let edited_bound = rust_bound_timeout(2);
    f.write_files(&f.primary, &[("core/tests/sample_test.rs", &edited_bound)]);
    let mut out = Vec::new();
    let err = check_working_tree_ratchet(&f.primary, &base, &mut out).expect_err("uncommitted");
    assert!(
        err.to_string()
            .contains("devloop.bound.rust_test.timeout: branch 2 > limit 1 (main 1, +1)")
    );

    f.write_files(
        &f.primary,
        &[
            ("core/tests/sample_test.rs", &base_bound),
            ("core/tests/untracked_new.rs", &base_bound),
        ],
    );
    let err2 = check_working_tree_ratchet(&f.primary, &base, &mut out).expect_err("untracked");
    assert!(
        err2.to_string()
            .contains("devloop.bound.rust_test.timeout: branch 2 > limit 1 (main 1, +1)")
    );

    let _unused: BTreeMap<String, String> = BTreeMap::new();
    let head = f.git(&f.primary, &["rev-parse", "HEAD"]);
    assert!(check_static_debt_ratchet(&f.primary, &base, &head, &mut out, None).is_ok());
}
