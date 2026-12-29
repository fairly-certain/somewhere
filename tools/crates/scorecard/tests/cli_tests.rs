//! Ported CLI tests from `tools/cmd/sw-scorecard/main_test.go`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use jiff::Timestamp;
use sw_scorecard::{
    Better, HostLimit, Line, RUN_QUICK, Threshold, Thresholds, append_lines, load_thresholds,
    run_cli, write_thresholds,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
}

fn invoke(args: &[&str]) -> (i32, String, String) {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(&owned, &mut out, &mut err).expect("run_cli");
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn th(limit: f64, unit: &str, better: Better, noise: f64) -> Threshold {
    Threshold {
        limit,
        unit: unit.to_owned(),
        better,
        noise,
        floor: 0.0,
        reason: String::new(),
        target: 0.0,
        hosts: BTreeMap::new(),
    }
}

#[test]
fn check_fails_on_stale_commit_and_complete_missing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let thresholds = dir.path().join("thresholds.json");
    let mut map = Thresholds::new();
    map.insert(
        "eval.correct@eval-scripted".to_owned(),
        th(1.0, "ratio", Better::Higher, 0.0),
    );
    map.insert(
        "quality.sweep.boundaries@quick".to_owned(),
        th(40.0, "count", Better::Higher, 0.0),
    );
    write_thresholds(&thresholds, &map).expect("write thresholds");

    let at: Timestamp = "2026-11-08T01:00:00Z".parse().expect("ts");
    let old_at = Timestamp::from_second(at.as_second() - 86_400).expect("old ts");
    let current = Line {
        metric: "eval.correct".to_owned(),
        run: "eval-scripted".to_owned(),
        value: 1.0,
        unit: "ratio".to_owned(),
        stat: "mean".to_owned(),
        n: 40,
        commit: "7b95a26d".to_owned(),
        at,
        ..Line::default()
    };
    let old = Line {
        metric: "quality.sweep.boundaries".to_owned(),
        run: "quick".to_owned(),
        value: 45.0,
        unit: "count".to_owned(),
        stat: "value".to_owned(),
        n: 15,
        at: old_at,
        ..Line::default()
    };
    let stale_file = dir.path().join("stale.jsonl");
    append_lines(&stale_file, &[current.clone(), old]).expect("write stale");

    let t_str = thresholds.to_string_lossy();
    let s_str = stale_file.to_string_lossy();
    let (code, out, _) = invoke(&[
        "check",
        "--thresholds",
        &t_str,
        "--commit",
        "7b95a26d",
        &s_str,
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("stale     quality.sweep.boundaries@quick = 45 count"),
        "{out}"
    );
    assert!(
        out.contains("1 line(s) this commit did not measure"),
        "{out}"
    );
    assert!(
        !out.contains("eval.correct@eval-scripted = 1 ratio, measured"),
        "{out}"
    );

    let (code, out, _) = invoke(&["check", "--thresholds", &t_str, &s_str]);
    assert_eq!(code, 0, "{out}");

    let fresh_file = dir.path().join("fresh.jsonl");
    let fresh_line = Line {
        metric: "quality.sweep.boundaries".to_owned(),
        run: "quick".to_owned(),
        value: 551.0,
        unit: "count".to_owned(),
        stat: "value".to_owned(),
        n: 15,
        commit: "7b95a26d1".to_owned(),
        at,
        ..Line::default()
    };
    append_lines(&fresh_file, &[current.clone(), fresh_line]).expect("write fresh");
    let f_str = fresh_file.to_string_lossy();
    let (code, out, _) = invoke(&[
        "check",
        "--thresholds",
        &t_str,
        "--commit",
        "7b95a26d",
        &f_str,
    ]);
    assert_eq!(code, 0, "{out}");

    let only_cur = dir.path().join("only_cur.jsonl");
    append_lines(&only_cur, &[current]).expect("write only_cur");
    let oc_str = only_cur.to_string_lossy();
    let (code, out, _) = invoke(&[
        "check",
        "--thresholds",
        &t_str,
        "--complete",
        "quick",
        &oc_str,
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("missing   quality.sweep.boundaries@quick"),
        "{out}"
    );

    let (code, out, _) = invoke(&[
        "check",
        "--thresholds",
        &t_str,
        "--complete",
        "quick",
        &f_str,
    ]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn ratchet_says_whose_limit_it_moved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let thresholds = dir.path().join("thresholds.json");
    let mut hosts = BTreeMap::new();
    hosts.insert(
        "darwin".to_owned(),
        HostLimit {
            limit: 40.0,
            noise: 0.5,
            floor: 0.0,
            reason: "fullfsync".to_owned(),
            finding: "F165".to_owned(),
        },
    );
    let mut map = Thresholds::new();
    map.insert(
        "p7.a@quick".to_owned(),
        Threshold {
            limit: 10.0,
            unit: "ms".to_owned(),
            better: Better::Lower,
            noise: 0.5,
            floor: 0.0,
            reason: String::new(),
            target: 250.0,
            hosts,
        },
    );
    write_thresholds(&thresholds, &map).expect("write");

    let lines = dir.path().join("scorecard.jsonl");
    append_lines(
        &lines,
        &[Line {
            metric: "p7.a".to_owned(),
            run: RUN_QUICK.to_owned(),
            value: 16.0,
            unit: "ms".to_owned(),
            stat: "p95".to_owned(),
            n: 1,
            os: "darwin".to_owned(),
            ..Line::default()
        }],
    )
    .expect("append");

    let (code, out, _) = invoke(&[
        "ratchet",
        "--thresholds",
        &thresholds.to_string_lossy(),
        "--host",
        "linux",
        &lines.to_string_lossy(),
    ]);
    assert_eq!(code, 0);
    assert_eq!(out, "p7.a@quick, darwin's own limit: 40 -> 24\n");
    let loaded = load_thresholds(&thresholds).expect("reload");
    assert_eq!(loaded["p7.a@quick"].limit, 10.0);
    assert_eq!(loaded["p7.a@quick"].hosts["darwin"].limit, 24.0);
}

#[test]
fn retry_and_check_show_every_run_of_quick_gate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let thresholds = dir.path().join("thresholds.json");
    let mut map = Thresholds::new();
    map.insert("p7.a@quick".to_owned(), th(10.0, "ms", Better::Lower, 0.5));
    write_thresholds(&thresholds, &map).expect("write");
    let lines = dir.path().join("scorecard.jsonl");
    let t_str = thresholds.to_string_lossy();
    let l_str = lines.to_string_lossy();

    for (attempt, val) in [(1, 30.0), (2, 18.0)] {
        append_lines(
            &lines,
            &[Line {
                metric: "p7.a".to_owned(),
                run: "quick".to_owned(),
                value: val,
                unit: "ms".to_owned(),
                stat: "p95".to_owned(),
                n: 50,
                os: "linux".to_owned(),
                attempt,
                ..Line::default()
            }],
        )
        .expect("append");
    }
    let (code, out, _) = invoke(&["retry", "--thresholds", &t_str, &l_str]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains(
            "again     p7.a@quick = 18 ms against at most 10 within 50%, the best of 2 runs: 30, 18"
        ),
        "{out}"
    );

    append_lines(
        &lines,
        &[Line {
            metric: "p7.a".to_owned(),
            run: "quick".to_owned(),
            value: 12.0,
            unit: "ms".to_owned(),
            stat: "p95".to_owned(),
            n: 50,
            os: "linux".to_owned(),
            attempt: 3,
            ..Line::default()
        }],
    )
    .expect("append");
    let (code, out, _) = invoke(&["retry", "--thresholds", &t_str, &l_str]);
    assert_eq!(code, 0, "{out}");
    assert!(out.is_empty(), "{out}");

    let (code, out, _) = invoke(&["check", "--thresholds", &t_str, &l_str]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("pass      p7.a@quick = 12 ms against at most 10 within 50%, the best of 3 runs: 30, 18, 12"),
        "{out}"
    );

    append_lines(
        &lines,
        &[Line {
            metric: "p7.a".to_owned(),
            run: "quick".to_owned(),
            value: 1.0,
            unit: "ms".to_owned(),
            stat: "p95".to_owned(),
            n: 50,
            os: "linux".to_owned(),
            stores: "tmpfs".to_owned(),
            attempt: 4,
            ..Line::default()
        }],
    )
    .expect("append");
    let (code, out, _) = invoke(&["check", "--thresholds", &t_str, &l_str]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("the stores were on tmpfs, a RAM disk, and the limit was taken on a disk"),
        "{out}"
    );
    assert!(!out.contains("regressed"), "{out}");

    let (code, out, _) = invoke(&["retry", "--thresholds", &t_str, &l_str]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn check_holds_nightly_f36_miss_as_known_and_retry_broken_list_is_final() {
    let root = repo_root();
    let thresholds = root.join("tools/testdata/scorecard/thresholds.json");
    let nightly = root.join("tools/cmd/sw-scorecard/testdata/nightly-2026-11-17.jsonl");
    let entry = r#"[{"id": "p7.core.view.machines_every_row@full", "kind": "metric", "finding": "F36", "at_most": 2200, "reason": "read whole"}]"#;

    let dir = tempfile::tempdir().expect("tempdir");
    let findings = dir.path().join("findings");
    fs::create_dir_all(&findings).expect("mkdir");
    sw_tools_core::atomic::write_atomic(&findings.join("F36.md"), b"# F36\n", 0o600, 0o700)
        .expect("write F36");
    let known = dir.path().join("known-failures.json");
    sw_tools_core::atomic::write_atomic(&known, entry.as_bytes(), 0o600, 0o700)
        .expect("write known");
    let empty_known = dir.path().join("empty.json");
    sw_tools_core::atomic::write_atomic(&empty_known, b"[]", 0o600, 0o700).expect("write empty");

    let t_str = thresholds.to_string_lossy();
    let n_str = nightly.to_string_lossy();
    let k_str = known.to_string_lossy();
    let f_str = findings.to_string_lossy();

    let (code, out, _) = invoke(&[
        "check",
        "--thresholds",
        &t_str,
        "--known",
        &k_str,
        "--findings",
        &f_str,
        "--host",
        "linux",
        "--commit",
        "7831f28a57",
        &n_str,
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("known     F36: p7.core.view.machines_every_row@full = 1095.208 ms against at most 100 within 50%"),
        "{out}"
    );
    assert!(
        out.contains("1 known failure(s) recorded and not failed"),
        "{out}"
    );

    let (code, out, _) = invoke(&[
        "check",
        "--thresholds",
        &t_str,
        "--known",
        &empty_known.to_string_lossy(),
        "--findings",
        &f_str,
        "--host",
        "linux",
        "--commit",
        "7831f28a57",
        &n_str,
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("1 metric(s) regressed past their limit"),
        "{out}"
    );

    let (code, out, _) = invoke(&[
        "check",
        "--thresholds",
        &t_str,
        "--known",
        &k_str,
        "--findings",
        &f_str,
        "--host",
        "linux",
        "--commit",
        "7831f28a57",
        "--complete",
        "full",
        &n_str,
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("missing   kernel.step.p99@full"), "{out}");

    // Broken list: retry exits 2, check exits 1
    let none = dir.path().join("none");
    let (code, out, _) = invoke(&[
        "retry",
        "--thresholds",
        &t_str,
        "--known",
        &k_str,
        "--findings",
        &none.to_string_lossy(),
        &n_str,
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("F36 is closed"), "{out}");

    let (code, out, _) = invoke(&[
        "check",
        "--thresholds",
        &t_str,
        "--known",
        &k_str,
        "--findings",
        &none.to_string_lossy(),
        &n_str,
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("F36 is closed"), "{out}");
}

#[test]
fn cli_usage_errors_exit_2() {
    let (code, _, err) = invoke(&[]);
    assert_eq!(code, 2);
    assert!(err.contains("usage:"), "{err}");

    let dir = tempfile::tempdir().expect("tempdir");
    let t = dir.path().join("t.json");
    write_thresholds(&t, &Thresholds::new()).expect("write");
    let s = dir.path().join("s.jsonl");
    sw_tools_core::atomic::write_atomic(&s, b"", 0o600, 0o700).expect("write");
    let (code, _, err) = invoke(&[
        "bogus",
        "--thresholds",
        &t.to_string_lossy(),
        &s.to_string_lossy(),
    ]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown command"), "{err}");
}
