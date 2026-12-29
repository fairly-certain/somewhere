use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use sw_tools_core::process::{CommandSpec, run_captured};

use crate::LaneError;
use crate::check::{
    CheckRequest, CheckResult, EXCEPTION_LOG, KIND_CLAIM, KIND_EXCEPTION, KIND_SKIP, LANE_FILE,
    Record, Refusal, THRESHOLDS, check_repo, exception_rules, skip_check,
};
use crate::map::{LANES, MAP_FILE, Map, ORCHESTRATOR, Rule, SHARED, embedded, parse};
use crate::sha256::sha256_bytes;

pub(crate) const TEST_MAP: &str = r#"
[lanes.core]
paths = ["core/", "testing/"]
[lanes.checks]
paths = [
    "cli/mk/",
    "cli/Makefile",
    "cli/cmd/forge-*/",   # a glob within one element
]
[lanes.families]
paths = []
[lanes.providers]
paths = []
[lanes.interfaces]
paths = ["cli/", "cli/cmd/sw-guestd/"]
[lanes.scenarios]
paths = ["testing/scenario/", "fixtures/*.yaml"]
[shared]
paths = ["Cargo.lock", "cli/internal/contract/*.gen.go", "docs/"]
[orchestrator]
paths = ["Cargo.toml", "docs/plan.md"]
"#;

pub(crate) const FAMILIES_EMPTY: &str = "[lanes.families]\npaths = []";

pub(crate) fn fixed_time() -> Timestamp {
    "2026-11-17T12:00:00Z".parse().expect("timestamp")
}

pub(crate) fn git_in(dir: &Path, args: &[&str]) -> String {
    let out = run_captured(
        &CommandSpec::new("git")
            .cwd(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .args(args.iter().copied()),
    )
    .expect("spawn git");
    assert!(
        out.success,
        "git {:?} failed ({}): {}",
        args,
        out.code,
        out.stderr_trimmed()
    );
    String::from_utf8(out.stdout)
        .expect("utf8")
        .trim_end_matches('\n')
        .to_owned()
}

pub(crate) fn git_repo(files: &[&str]) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().to_path_buf();
    git_in(&dir, &["init", "-q", "-b", "main"]);
    for &f in files {
        let p = dir.join(f);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&p, format!("{f}\n")).expect("write");
    }
    git_in(&dir, &["add", "-A"]);
    git_in(&dir, &["commit", "-q", "-m", "init"]);
    (tmp, dir)
}

fn check_with(dir: &Path, env_lane: &str, exception: &str) -> CheckResult {
    let m = parse(TEST_MAP.as_bytes()).expect("parse map");
    check_repo(&CheckRequest {
        dir: dir.to_path_buf(),
        env_lane: env_lane.to_owned(),
        exception: exception.to_owned(),
        range: String::new(),
        lane: String::new(),
        map: m,
        now: fixed_time(),
    })
    .expect("check_repo")
}

fn read_log(git_dir: &Path) -> Vec<Record> {
    let data = fs::read_to_string(git_dir.join("somewhere").join(EXCEPTION_LOG)).expect("read log");
    data.lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str::<Record>(l).expect("parse record"))
        .collect()
}

pub(crate) struct NewPathFixture {
    _tmp: tempfile::TempDir,
    pub(crate) dir: PathBuf,
    primary: String,
    pub(crate) base: String,
    map: Map,
}

impl NewPathFixture {
    pub(crate) fn new() -> Self {
        let primary = TEST_MAP.replace(
            "paths = [\"Cargo.toml\", \"docs/plan.md\"]",
            &format!("paths = [\"Cargo.toml\", \"docs/plan.md\", \"{MAP_FILE}\"]"),
        );
        let map = parse(primary.as_bytes()).expect("parse primary");
        let (tmp, dir) = git_repo(&["core/kernel/k.rs", "cli/mk/x.mk", "docs/a.md"]);
        let f = Self {
            _tmp: tmp,
            dir,
            primary,
            base: String::new(),
            map,
        };
        f.write(MAP_FILE, &f.primary);
        f.commit("the map");
        let base = git_in(&f.dir, &["rev-parse", "HEAD"]);
        git_in(&f.dir, &["checkout", "-q", "-b", "k"]);
        Self { base, ..f }
    }

    pub(crate) fn write(&self, name: &str, text: &str) {
        let path = self.dir.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(path, text).expect("write");
        git_in(&self.dir, &["add", "-A"]);
    }

    pub(crate) fn with_map(&self, old: &str, replacement: &str) {
        assert!(self.primary.contains(old), "map has no {old:?}");
        self.write(MAP_FILE, &self.primary.replace(old, replacement));
    }

    pub(crate) fn commit(&self, msg: &str) {
        git_in(&self.dir, &["commit", "-q", "-m", msg]);
    }

    pub(crate) fn judge(
        &self,
        lane_name: &str,
        rng: &str,
        exception: &str,
    ) -> Result<CheckResult, LaneError> {
        check_repo(&CheckRequest {
            dir: self.dir.clone(),
            env_lane: if rng.is_empty() {
                lane_name.to_owned()
            } else {
                String::new()
            },
            exception: exception.to_owned(),
            range: rng.to_owned(),
            lane: if rng.is_empty() {
                String::new()
            } else {
                lane_name.to_owned()
            },
            map: self.map.clone(),
            now: fixed_time(),
        })
    }
}

#[test]
fn sha256_matches_fips_vector() {
    let digest = sha256_bytes(b"abc");
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn owner_takes_most_specific_rule() {
    let m = parse(TEST_MAP.as_bytes()).expect("parse");
    let cases = [
        ("core/kernel/src/lib.rs", "core", "core/"),
        ("testing/boundary/src/lib.rs", "core", "testing/"),
        (
            "testing/scenario/src/lib.rs",
            "scenarios",
            "testing/scenario/",
        ),
        ("cli/internal/cli/root.go", "interfaces", "cli/"),
        ("cli/Makefile", "checks", "cli/Makefile"),
        ("cli/mk/loop.mk", "checks", "cli/mk/"),
        ("cli/cmd/forge-land/main.go", "checks", "cli/cmd/forge-*/"),
        (
            "cli/cmd/sw-guestd/main.go",
            "interfaces",
            "cli/cmd/sw-guestd/",
        ),
        ("cli/cmd/llm-review/main.go", "interfaces", "cli/"),
        (
            "cli/internal/contract/contract.gen.go",
            "shared",
            "cli/internal/contract/*.gen.go",
        ),
        ("cli/internal/contract/contract.go", "interfaces", "cli/"),
        ("Cargo.toml", "orchestrator", "Cargo.toml"),
        ("core/kernel/Cargo.toml", "core", "core/"),
        ("Cargo.lock", "shared", "Cargo.lock"),
        ("docs/plan.md", "orchestrator", "docs/plan.md"),
        ("docs/other.md", "shared", "docs/"),
        ("fixtures/a.yaml", "scenarios", "fixtures/*.yaml"),
    ];
    for (path, want_owner, want_pat) in cases {
        let (owner, rule) = m.owner(path).expect("owner");
        assert_eq!(
            (owner, rule.pattern.as_str()),
            (want_owner, want_pat),
            "path {path}"
        );
    }
    for p in ["README.md", "fixtures/a.json", "fixtures/sub/a.yaml"] {
        assert!(matches!(m.owner(p), Err(LaneError::NoOwner(_))), "path {p}");
    }
}

#[test]
fn owner_refuses_two_owners_of_one_specificity() {
    let m = Map {
        rules: vec![
            Rule::new("a/*.go", "core").expect("r1"),
            Rule::new("a/x.g*", "checks").expect("r2"),
        ],
    };
    let err = m.owner("a/x.go").unwrap_err().to_string();
    assert!(err.contains("two owners"), "got {err}");

    let same = Map {
        rules: vec![
            Rule::new("a/*.go", "core").expect("r1"),
            Rule::new("a/x.g*", "core").expect("r2"),
        ],
    };
    let (owner, _) = same.owner("a/x.go").expect("same owner");
    assert_eq!(owner, "core");
}

#[test]
fn parse_refuses_unknown_forms() {
    let bad_cases = [
        (
            "unknown table",
            TEST_MAP.replace("[lanes.families]", "[lanes.family]"),
        ),
        (
            "missing table",
            TEST_MAP.replace(
                "[orchestrator]\npaths = [\"Cargo.toml\", \"docs/plan.md\"]",
                "",
            ),
        ),
        (
            "twice",
            TEST_MAP.replace("\"Cargo.lock\"", "\"Cargo.lock\", \"core/\""),
        ),
        (
            "bad pattern",
            TEST_MAP.replace("\"Cargo.lock\"", "\"../x\""),
        ),
        ("bracket", TEST_MAP.replace("\"Cargo.lock\"", "\"[ab]\"")),
        ("unquoted", TEST_MAP.replace("\"Cargo.lock\"", "Cargo.lock")),
        (
            "other key",
            TEST_MAP.replace("[shared]\n", "[shared]\nowner = \"x\"\n"),
        ),
        ("unclosed", format!("{TEST_MAP}[x]\n")),
        (
            "open array",
            format!(
                "{}\n",
                TEST_MAP
                    .trim()
                    .strip_suffix("\"docs/plan.md\"]")
                    .expect("trim")
            ),
        ),
    ];
    for (name, text) in bad_cases {
        assert!(parse(text.as_bytes()).is_err(), "{name}: parse passed");
    }
}

#[test]
fn embedded_map_names_every_lane_and_sw_tools() {
    let m = embedded().expect("embedded");
    for name in LANES.iter().copied().chain([SHARED, ORCHESTRATOR]) {
        assert!(!m.paths(name).is_empty(), "{name} owns no pattern");
    }
    for stem in [
        "checks",
        "dev-loop",
        "land",
        "lane",
        "register",
        "scorecard",
        "worktree",
    ] {
        let p = format!("tools/cmd/sw-{stem}/main.go");
        let (owner, _) = m.owner(&p).expect("owner");
        assert_eq!(owner, "checks", "{p}");
    }
    let (owner, _) = m.owner("tools/cmd/sw-eval/main.go").expect("owner");
    assert_eq!(owner, "interfaces");
}

#[test]
fn every_tracked_path_has_one_owner() {
    let m = embedded().expect("embedded");
    let top_out = run_captured(&CommandSpec::new("git").args(["rev-parse", "--show-toplevel"]))
        .expect("git top");
    if !top_out.success {
        return;
    }
    let top = top_out.stdout_trimmed().expect("utf8");
    let ls = run_captured(&CommandSpec::new("git").cwd(&top).args(["ls-files", "-z"]))
        .expect("ls-files");
    assert!(ls.success);
    let text = String::from_utf8(ls.stdout).expect("utf8");
    for p in text.split('\0').filter(|s| !s.is_empty()) {
        assert!(m.owner(p).is_ok(), "tracked path {p} has no unique owner");
    }
}

#[test]
fn check_judges_renames_and_deletions() {
    let (_tmp, dir) = git_repo(&["cli/internal/a.go", "core/kernel/k.rs", "cli/mk/x.mk"]);
    git_in(&dir, &["mv", "cli/internal/a.go", "core/kernel/a.go"]);
    let r = check_with(&dir, "interfaces", "");
    assert_eq!(
        r.refused,
        vec![Refusal {
            path: "core/kernel/a.go".into(),
            owner: "core".into()
        }]
    );
    let r = check_with(&dir, "core", "");
    assert_eq!(
        r.refused,
        vec![Refusal {
            path: "cli/internal/a.go".into(),
            owner: "interfaces".into()
        }]
    );
    git_in(&dir, &["reset", "-q", "--hard"]);
    git_in(&dir, &["rm", "-q", "cli/mk/x.mk"]);
    let r = check_with(&dir, "interfaces", "");
    assert_eq!(
        r.refused,
        vec![Refusal {
            path: "cli/mk/x.mk".into(),
            owner: "checks".into()
        }]
    );
}

#[test]
fn check_lane_sources_and_exceptions() {
    let (_tmp, dir) = git_repo(&["core/kernel/k.rs", "cli/internal/a.go", "docs/a.md"]);
    fs::write(dir.join("core/kernel/k.rs"), "changed\n").expect("write");
    fs::write(dir.join("docs/a.md"), "changed\n").expect("write");
    git_in(&dir, &["add", "-A"]);

    let r = check_with(&dir, "", "");
    assert!(r.lane.is_empty() && r.refused.is_empty());
    assert!(check_with(&dir, "orchestrator", "").refused.is_empty());

    let git_dir = dir.join(".git");
    fs::write(git_dir.join(LANE_FILE), "interfaces\n").expect("lane file");
    let r = check_with(&dir, "", "");
    assert_eq!(r.lane, "interfaces");
    assert_eq!(
        r.refused,
        vec![Refusal {
            path: "core/kernel/k.rs".into(),
            owner: "core".into()
        }]
    );
    let mut report = Vec::new();
    r.report(&mut report);
    let rep = String::from_utf8(report).expect("utf8");
    for want in [
        "core/kernel/k.rs  (owned by the core lane)",
        "ask the orchestrator",
        "SOMEWHERE_LANE_EXCEPTION",
    ] {
        assert!(rep.contains(want), "report lacks {want:?}:\n{rep}");
    }

    let r = check_with(&dir, "core", "");
    assert!(r.refused.is_empty() && r.claimed && !r.logged.is_empty());
    let r = check_with(&dir, "", "core/kernel/*.rs other/");
    assert!(r.refused.is_empty() && r.excepted == vec!["core/kernel/k.rs"]);

    let lines = read_log(&git_dir);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].kind, KIND_CLAIM);
    assert_eq!(lines[0].lane, "core");
    assert_eq!(lines[0].lane_file, "interfaces");
    assert_eq!(lines[0].paths, vec!["core/kernel/k.rs", "docs/a.md"]);
    assert_eq!(lines[1].kind, KIND_EXCEPTION);
    assert_eq!(lines[1].lane, "interfaces");
    assert_eq!(lines[1].globs, vec!["core/kernel/*.rs", "other/"]);
    assert_eq!(lines[1].paths, vec!["core/kernel/k.rs"]);
    assert_eq!(lines[1].branch, "main");

    assert!(!check_with(&dir, "interfaces", "core/kernel/").claimed);

    let m = parse(TEST_MAP.as_bytes()).expect("map");
    let (name, logged) = skip_check(&CheckRequest {
        dir: dir.clone(),
        env_lane: String::new(),
        exception: String::new(),
        range: String::new(),
        lane: String::new(),
        map: m,
        now: fixed_time(),
    })
    .expect("skip");
    assert_eq!(name, "interfaces");
    assert!(!logged.is_empty());
    let last = read_log(&git_dir).pop().expect("last");
    assert_eq!(last.kind, KIND_SKIP);
    assert_eq!(last.lane, "interfaces");

    git_in(&dir, &["reset", "-q", "core/kernel/k.rs"]);
    assert!(check_with(&dir, "", "core/").logged.is_empty());
}

#[test]
fn exception_globs_require_literal_first_element() {
    for glob in ["*/", "*", "?ore/", "c*/kernel/", "*.rs"] {
        let err = exception_rules(&[glob.to_owned()]).unwrap_err().to_string();
        assert!(err.contains("must begin with a literal"), "{glob}: {err}");
    }
    assert!(
        exception_rules(&[
            "core/".into(),
            "core/*/src/*.rs".into(),
            "Cargo.toml".into()
        ])
        .is_ok()
    );

    let (_tmp, dir) = git_repo(&["core/kernel/k.rs"]);
    fs::write(dir.join("core/kernel/k.rs"), "changed\n").expect("write");
    git_in(&dir, &["add", "-A"]);
    let m = parse(TEST_MAP.as_bytes()).expect("map");
    assert!(
        check_repo(&CheckRequest {
            dir,
            env_lane: "interfaces".into(),
            exception: "*/".into(),
            range: String::new(),
            lane: String::new(),
            map: m,
            now: fixed_time(),
        })
        .is_err()
    );
}

#[test]
fn check_range_judges_every_commit() {
    let (_tmp, dir) = git_repo(&["cli/internal/a.go", "core/kernel/k.rs"]);
    let base = git_in(&dir, &["rev-parse", "HEAD"]);
    for (i, f) in ["core/kernel/k.rs", "cli/internal/a.go"].iter().enumerate() {
        fs::write(dir.join(f), format!("{}\n", (b'a' + i as u8) as char)).expect("write");
        git_in(&dir, &["commit", "-q", "-am", f]);
    }
    git_in(&dir, &["checkout", "-q", &base, "--", "core/kernel/k.rs"]);
    git_in(&dir, &["commit", "-q", "-m", "back"]);
    let m = parse(TEST_MAP.as_bytes()).expect("map");
    let mut req = CheckRequest {
        dir,
        env_lane: String::new(),
        exception: String::new(),
        range: format!("{base}..HEAD"),
        lane: "interfaces".into(),
        map: m,
        now: fixed_time(),
    };
    let r = check_repo(&req).expect("check");
    assert_eq!(
        r.refused,
        vec![Refusal {
            path: "core/kernel/k.rs".into(),
            owner: "core".into()
        }]
    );
    assert_eq!(r.source, "--lane");
    req.exception = "core/kernel/".into();
    let r = check_repo(&req).expect("with exc");
    assert!(r.passed() && r.logged.is_empty());
    req.lane.clear();
    assert!(matches!(check_repo(&req), Err(LaneError::Usage(_))));
}

#[test]
fn thresholds_are_a_ratchet() {
    let old = r#"{
  "a@x": {"limit":10,"better":"lower","noise":0,"reason":"r"},
  "b@x": {"limit":90,"better":"higher","noise":0.1,"reason":"r"},
  "c@x": {"limit":5,"better":"lower","noise":0,"reason":"r"}
}"#;
    let (_tmp, dir) = git_repo(&["README.md"]);
    let write_th = |text: &str| {
        let p = dir.join(THRESHOLDS);
        fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        fs::write(&p, text).expect("write");
        git_in(&dir, &["add", THRESHOLDS]);
    };
    write_th(old);
    git_in(&dir, &["commit", "-q", "-m", "thresholds"]);
    let mut m = parse(TEST_MAP.as_bytes()).expect("map");
    m.rules.push(Rule::new(THRESHOLDS, SHARED).expect("rule"));

    let judge = |lane: &str| -> CheckResult {
        check_repo(&CheckRequest {
            dir: dir.clone(),
            env_lane: lane.into(),
            exception: String::new(),
            range: String::new(),
            lane: String::new(),
            map: m.clone(),
            now: fixed_time(),
        })
        .expect("check")
    };

    let tightened = format!(
        "{},\n  \"d@x\": {{\"limit\":1,\"better\":\"lower\",\"noise\":0,\"reason\":\"new\"}}\n}}",
        old.replace("\"limit\":10", "\"limit\":9")
            .replace("\"limit\":90", "\"limit\":95")
            .strip_suffix('}')
            .expect("brace")
    );
    let cases = [
        ("tighten and add", tightened, ""),
        (
            "loosen lower",
            old.replace("\"limit\":10", "\"limit\":11"),
            "a@x: limit loosened from 10 to 11",
        ),
        (
            "loosen higher",
            old.replace("\"limit\":90", "\"limit\":80"),
            "b@x: limit loosened from 90 to 80",
        ),
        (
            "remove",
            old.replace(
                ",\n  \"c@x\": {\"limit\":5,\"better\":\"lower\",\"noise\":0,\"reason\":\"r\"}",
                "",
            ),
            "c@x: removed",
        ),
        (
            "flip",
            old.replace(
                "\"limit\":5,\"better\":\"lower\"",
                "\"limit\":5,\"better\":\"higher\"",
            ),
            "c@x: better changed",
        ),
        (
            "widen noise",
            old.replace("\"noise\":0.1", "\"noise\":0.2"),
            "b@x: noise widened",
        ),
    ];
    for (name, text, want) in cases {
        write_th(&text);
        let r = judge("interfaces");
        if want.is_empty() {
            assert!(r.passed(), "{name}: {:?}", r.ratchet);
        } else {
            assert!(
                r.ratchet.len() == 1 && r.ratchet[0].starts_with(want),
                "{name}: got {:?}, want prefix {want:?}",
                r.ratchet
            );
            assert!(
                judge("orchestrator").passed(),
                "{name}: orchestrator refused"
            );
        }
    }
    git_in(&dir, &["rm", "-q", "--cached", THRESHOLDS]);
    assert_eq!(judge("core").ratchet.len(), 3);
}
