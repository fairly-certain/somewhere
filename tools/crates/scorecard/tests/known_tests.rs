//! Ported tests from `tools/internal/scorecard/known_test.go`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use sw_scorecard::{
    Better, Cause, FINDINGS_DIR, KNOWN_FAILURES_FILE, KnownFailure, KnownFailures, KnownKind, Line,
    METRIC_KNOWN_FAILURES, RUN_DEV_LOOP, Status, Threshold, Thresholds, check,
    count_known_failures, findings_for, known_failures_beside, load_known_failures,
    load_thresholds, retry,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
}

fn make_line(metric: &str, run: &str, value: f64) -> Line {
    Line {
        metric: metric.to_owned(),
        run: run.to_owned(),
        value,
        unit: "ms".to_owned(),
        stat: "p95".to_owned(),
        n: 10,
        at: Timestamp::UNIX_EPOCH,
        ..Line::default()
    }
}

fn th(limit: f64, better: Better, noise: f64) -> Threshold {
    Threshold {
        limit,
        unit: String::new(),
        better,
        noise,
        floor: 0.0,
        reason: String::new(),
        target: 0.0,
        hosts: BTreeMap::new(),
    }
}

fn write_file(path: &Path, content: &str) {
    sw_tools_core::atomic::write_atomic(path, content.as_bytes(), 0o600, 0o700)
        .expect("write_atomic");
}

fn known_fixture(dir: &Path, text: &str, open: &[&str]) -> (PathBuf, PathBuf) {
    let findings = dir.join("findings");
    fs::create_dir_all(&findings).expect("mkdir findings");
    for f in open {
        write_file(&findings.join(format!("{f}.md")), &format!("# {f}\n"));
    }
    let path = dir.join(KNOWN_FAILURES_FILE);
    write_file(&path, text);
    (path, findings)
}

const F36: &str = r#"[{"id": "p7.core.view.machines_every_row@full", "kind": "metric", "finding": "F36", "at_most": 2200, "reason": "read whole"}]"#;

#[test]
fn known_failure_closed_finding_fails() {
    let d1 = tempfile::tempdir().expect("tempdir");
    let (p1, f1) = known_fixture(d1.path(), F36, &["F36"]);
    let known = load_known_failures(&p1, &f1).expect("open finding");
    assert_eq!(known.len(), 1);
    assert_eq!(known.0[0].finding, "F36");

    let d2 = tempfile::tempdir().expect("tempdir");
    let (p2, f2) = known_fixture(d2.path(), F36, &["F37"]);
    let err = load_known_failures(&p2, &f2)
        .expect_err("closed finding")
        .to_string();
    assert!(
        err.contains("F36 is closed") && err.contains("remove the entry"),
        "{err}"
    );
}

#[test]
fn apply_holds_listed_miss_and_fails_listed_pass() {
    let mut thresholds = Thresholds::new();
    thresholds.insert(
        "p7.core.view.machines_every_row@full".to_owned(),
        th(100.0, Better::Lower, 0.5),
    );
    thresholds.insert("p7.other@full".to_owned(), th(100.0, Better::Lower, 0.5));
    let known = KnownFailures(vec![KnownFailure {
        id: "p7.core.view.machines_every_row@full".to_owned(),
        kind: KnownKind(KnownKind::METRIC.to_owned()),
        finding: "F36".to_owned(),
        reason: "r".to_owned(),
        at_most: Some(2200.0),
    }]);

    let verdicts = known.apply(&check(
        &thresholds,
        &[
            make_line("p7.core.view.machines_every_row", "full", 1095.0),
            make_line("p7.other", "full", 200.0),
        ],
        "linux",
    ));
    assert_eq!(verdicts[0].status, Status::Known);
    assert_eq!(verdicts[0].known.as_ref().expect("k").finding, "F36");
    assert_eq!(verdicts[1].status, Status::Fail);
    assert_eq!(verdicts[1].cause, Some(Cause::PastLimit));
    assert!(verdicts[1].known.is_none());

    let met = known.apply(&check(
        &thresholds,
        &[make_line("p7.core.view.machines_every_row", "full", 90.0)],
        "linux",
    ));
    assert_eq!(met[0].status, Status::Fail);
    assert_eq!(met[0].cause, Some(Cause::MeetsLimit));

    let mut on_ram = make_line("p7.core.view.machines_every_row", "full", 1095.0);
    on_ram.stores = "tmpfs".to_owned();
    let ram_v = known.apply(&check(&thresholds, &[on_ram], "linux"));
    assert_eq!(ram_v[0].status, Status::Fail);
    assert_eq!(ram_v[0].cause, Some(Cause::OnRAMDisk));

    let mut quick = Thresholds::new();
    quick.insert("p7.q@quick".to_owned(), th(100.0, Better::Lower, 0.5));
    let listed = KnownFailures(vec![KnownFailure {
        id: "p7.q@quick".to_owned(),
        kind: KnownKind(KnownKind::METRIC.to_owned()),
        finding: "F36".to_owned(),
        reason: "r".to_owned(),
        at_most: Some(2200.0),
    }]);
    let slow = [make_line("p7.q", "quick", 1095.0)];
    assert!(retry(&listed.apply(&check(&quick, &slow, "linux"))).is_empty());
    assert_eq!(retry(&check(&quick, &slow, "linux")).len(), 1);
}

#[test]
fn known_failures_refuse_duplicate_and_malformed_entries() {
    let entry = |id: &str, kind: &str, finding: &str, reason: &str| {
        format!(
            r#"{{"id": "{id}", "kind": "{kind}", "finding": "{finding}", "at_most": 2200, "reason": "{reason}"}}"#
        )
    };
    let good = entry("a.b@full", "metric", "F36", "r");
    let cases = [
        (format!("[{good}, {good}]"), "listed twice"),
        (format!("[{}]", entry("a.b@full", "go-test", "F36", "r")), r#"kind "go-test""#),
        (format!("[{}]", entry("a.b", "metric", "F36", "r")), "metric@run"),
        (format!("[{}]", entry("a.b@", "metric", "F36", "r")), "metric@run"),
        (format!("[{}]", entry("a.b@full", "metric", "36", "r")), "F and a number"),
        (format!("[{}]", entry("a.b@full", "metric", "F36", " ")), "needs a reason"),
        (format!("[{}]", entry("", "metric", "F36", "r")), "no id"),
        (
            r#"[{"id": "a.b@full", "kind": "metric", "finding": "F36", "at_most": 2200, "reason": "r", "test": "x"}]"#.to_owned(),
            r#"the member "test""#,
        ),
        (
            r#"[{"id": "a.b@full", "kind": "metric", "finding": "F36", "reason": "r"}]"#.to_owned(),
            "needs at_most",
        ),
        (format!("[{good}] {{not json"), "data after top-level value"),
        (format!("[{good}] []"), "data after top-level value"),
        (
            r#"[{"ID": "a.b@full", "kind": "metric", "finding": "F36", "at_most": 2200, "reason": "r"}]"#.to_owned(),
            r#"the member "ID""#,
        ),
    ];
    for (text, want) in cases {
        let dir = tempfile::tempdir().expect("tempdir");
        let (p, f) = known_fixture(dir.path(), &text, &["F36"]);
        let err = load_known_failures(&p, &f).expect_err(&text).to_string();
        assert!(err.contains(want), "{text}: got {err:?}, want {want:?}");
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let missing =
        load_known_failures(&dir.path().join(KNOWN_FAILURES_FILE), dir.path()).expect("missing");
    assert!(missing.is_empty());
    assert_eq!(count_known_failures(F36.as_bytes()).expect("count"), 1);
}

#[test]
fn repo_known_failures_hold() {
    let thresholds_path = repo_root().join("tools/testdata/scorecard/thresholds.json");
    let thresholds = load_thresholds(&thresholds_path).expect("thresholds");
    let known_path = known_failures_beside(&thresholds_path);
    let expected_findings = known_path
        .parent()
        .expect("parent")
        .join("..")
        .join("..")
        .join("..")
        .join(FINDINGS_DIR);
    assert_eq!(findings_for(&known_path), expected_findings);

    let known = load_known_failures(&known_path, &findings_for(&known_path)).expect("known");
    known.validate(&thresholds).expect("validate");
    let ceiling = thresholds
        .get(&format!("{METRIC_KNOWN_FAILURES}@{RUN_DEV_LOOP}"))
        .expect("ceiling");
    assert!((known.len() as f64) <= ceiling.limit);
}

#[test]
fn listed_miss_past_at_most_fails_and_bad_at_most_refused() {
    let key = "p7.core.view.machines_every_row@full";
    let mut thresholds = Thresholds::new();
    thresholds.insert(key.to_owned(), th(100.0, Better::Lower, 0.5));
    let listed = KnownFailures(vec![KnownFailure {
        id: key.to_owned(),
        kind: KnownKind(KnownKind::METRIC.to_owned()),
        finding: "F36".to_owned(),
        reason: "r".to_owned(),
        at_most: Some(2200.0),
    }]);

    for (val, want) in [
        (2200.0, Status::Known),
        (2201.0, Status::Fail),
        (60_000_000.0, Status::Fail),
    ] {
        let v = &listed.apply(&check(
            &thresholds,
            &[make_line("p7.core.view.machines_every_row", "full", val)],
            "linux",
        ))[0];
        assert_eq!(v.status, want);
        assert_eq!(want == Status::Fail, v.cause == Some(Cause::WorseThanKnown));
        let (_, held) = listed
            .judge(key, val, 100.0, Better::Lower)
            .expect("listed");
        let worse = listed.worse(key, val, Better::Lower).is_some();
        assert_ne!(held, worse);
        assert_eq!(worse, want == Status::Fail);
    }

    for bad_at_most in [100.0, 50.0] {
        let bad = KnownFailures(vec![KnownFailure {
            id: key.to_owned(),
            kind: KnownKind(KnownKind::METRIC.to_owned()),
            finding: "F36".to_owned(),
            reason: "r".to_owned(),
            at_most: Some(bad_at_most),
        }]);
        let err = bad
            .validate(&thresholds)
            .expect_err("bad at_most")
            .to_string();
        assert!(err.contains("not past the limit"), "{err}");
    }
}
