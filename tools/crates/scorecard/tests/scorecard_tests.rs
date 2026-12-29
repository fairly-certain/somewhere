//! Ported tests from `tools/internal/scorecard/scorecard_test.go` and `marks_test.go`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use sw_scorecard::{
    Better, Cause, HostLimit, Line, METRIC_COMPUTE_BRIEF_BYTES_150_PROVIDERS,
    METRIC_COMPUTE_BRIEF_BYTES_DEFAULT, RUN_DEV_LOOP, RUN_FULL, RUN_QUICK, RUN_RUST, Status,
    Threshold, Thresholds, append_lines, check, count_marks, filesystem_of, load_thresholds,
    missing, ratchet, read_lines, retry, throttle_notes, write_thresholds,
};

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

fn on_host(mut l: Line, host: &str) -> Line {
    l.os = host.to_owned();
    l
}

fn with_attempt(mut l: Line, attempt: i64) -> Line {
    l.attempt = attempt;
    l
}

fn with_stores(mut l: Line, stores: &str) -> Line {
    l.stores = stores.to_owned();
    l
}

fn throttled(mut l: Line, runner: &str, quota: f64) -> Line {
    l.os = "linux".to_owned();
    l.runner = runner.to_owned();
    l.cpu_quota = quota;
    l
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

fn darwin_own() -> Threshold {
    let mut hosts = BTreeMap::new();
    hosts.insert(
        "darwin".to_owned(),
        HostLimit {
            limit: 20.0,
            noise: 0.5,
            floor: 0.0,
            reason: "fullfsync".to_owned(),
            finding: "F165".to_owned(),
        },
    );
    Threshold {
        limit: 10.0,
        unit: "ms".to_owned(),
        better: Better::Lower,
        noise: 0.5,
        floor: 10.0,
        reason: String::new(),
        target: 250.0,
        hosts,
    }
}

fn runner_own() -> Threshold {
    let mut hosts = BTreeMap::new();
    hosts.insert(
        "linux".to_owned(),
        HostLimit {
            limit: 20.0,
            noise: 0.5,
            floor: 0.0,
            reason: "disk".to_owned(),
            finding: "F173".to_owned(),
        },
    );
    hosts.insert(
        "linux/throttled".to_owned(),
        HostLimit {
            limit: 40.0,
            noise: 0.5,
            floor: 0.0,
            reason: "the runner's CPU quota".to_owned(),
            finding: "F174".to_owned(),
        },
    );
    Threshold {
        limit: 10.0,
        unit: "ms".to_owned(),
        better: Better::Lower,
        noise: 0.5,
        floor: 10.0,
        reason: String::new(),
        target: 250.0,
        hosts,
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
}

#[test]
fn append_and_read_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("scorecard.jsonl");
    append_lines(&path, &[make_line("p7.a", "quick", 1.0)]).expect("append 1");
    append_lines(
        &path,
        &[
            make_line("p7.b", "quick", 2.0),
            make_line("p7.a", "quick", 3.0),
        ],
    )
    .expect("append 2");
    let got = read_lines(&path).expect("read");
    assert_eq!(got.len(), 3);
    assert_eq!(got[2].value, 3.0);
    assert_eq!(got[1].metric, "p7.b");
}

#[test]
fn append_with_no_path_writes_nothing() {
    append_lines(Path::new(""), &[make_line("p7.a", "quick", 1.0)]).expect("noop");
}

#[test]
fn append_refuses_invalid_line() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("s.jsonl");
    for l in [
        make_line("", "quick", 1.0),
        make_line("a b", "quick", 1.0),
        make_line("a@b", "quick", 1.0),
        make_line("p7.a", "", 1.0),
        make_line("p7.a", "quick", f64::NAN),
        make_line("p7.a", "quick", f64::INFINITY),
    ] {
        assert!(
            append_lines(&path, std::slice::from_ref(&l)).is_err(),
            "{l:?} accepted"
        );
    }
}

#[test]
fn check_uses_newest_line_and_noise_band() {
    let mut thresholds = Thresholds::new();
    thresholds.insert("p7.lat@quick".to_owned(), th(100.0, Better::Lower, 0.1));
    thresholds.insert("eval.ok@eval".to_owned(), th(0.8, Better::Higher, 0.05));
    thresholds.insert("p7.over@quick".to_owned(), th(100.0, Better::Lower, 0.1));

    let lines = vec![
        make_line("p7.lat", "quick", 500.0),
        make_line("p7.lat", "quick", 109.0),
        make_line("eval.ok", "eval", 0.75),
        make_line("p7.over", "quick", 111.0),
        make_line("p7.new", "quick", 1.0),
    ];
    let got: BTreeMap<String, Status> = check(&thresholds, &lines, "linux")
        .into_iter()
        .map(|v| (v.line.key(), v.status))
        .collect();
    assert_eq!(got.get("p7.lat@quick"), Some(&Status::Pass));
    assert_eq!(got.get("eval.ok@eval"), Some(&Status::Fail));
    assert_eq!(got.get("p7.over@quick"), Some(&Status::Fail));
    assert_eq!(got.get("p7.new@quick"), Some(&Status::Untracked));
}

#[test]
fn ratchet_only_tightens() {
    let mut thresholds = Thresholds::new();
    thresholds.insert("p7.fast@full".to_owned(), th(100.0, Better::Lower, 0.2));
    thresholds.insert("p7.close@full".to_owned(), th(100.0, Better::Lower, 0.2));
    thresholds.insert("p7.worse@full".to_owned(), th(100.0, Better::Lower, 0.2));
    thresholds.insert("eval.ok@eval".to_owned(), th(0.5, Better::Higher, 0.1));

    let lines = vec![
        make_line("p7.fast", "full", 10.0),
        make_line("p7.close", "full", 90.0),
        make_line("p7.worse", "full", 150.0),
        make_line("eval.ok", "eval", 0.9),
    ];
    let (out, changes) = ratchet(&thresholds, &lines, "linux");
    assert_eq!(out["p7.fast@full"].limit, 12.0);
    assert_eq!(out["p7.close@full"].limit, 100.0);
    assert_eq!(out["p7.worse@full"].limit, 100.0);
    assert_eq!(out["eval.ok@eval"].limit, 0.81);
    assert_eq!(changes.len(), 2);
    assert_eq!(thresholds["p7.fast@full"].limit, 100.0);
}

#[test]
fn ratchet_stops_at_floor() {
    let mut a = th(100.0, Better::Lower, 0.5);
    a.floor = 10.0;
    let mut b = th(0.5, Better::Higher, 0.1);
    b.floor = 0.8;
    let mut thresholds = Thresholds::new();
    thresholds.insert("p7.a@quick".to_owned(), a);
    thresholds.insert("eval.b@eval".to_owned(), b);

    let (out, _) = ratchet(
        &thresholds,
        &[
            make_line("p7.a", "quick", 1.0),
            make_line("eval.b", "eval", 0.99),
        ],
        "linux",
    );
    assert_eq!(out["p7.a@quick"].limit, 10.0);
    assert_eq!(out["eval.b@eval"].limit, 0.8);

    let (again, changes) = ratchet(&out, &[make_line("p7.a", "quick", 1.0)], "linux");
    assert!(changes.is_empty());
    assert_eq!(again["p7.a@quick"].limit, 10.0);
}

#[test]
fn missing_names_thresholds_of_kind_with_no_line() {
    let mut thresholds = Thresholds::new();
    thresholds.insert("p7.a@quick".to_owned(), th(10.0, Better::Lower, 0.0));
    thresholds.insert("p7.b@quick".to_owned(), th(10.0, Better::Lower, 0.0));
    thresholds.insert("p7.a@full".to_owned(), th(100.0, Better::Lower, 0.0));
    let lines = vec![
        make_line("p7.a", "quick", 1.0),
        make_line("p7.c", "quick", 1.0),
    ];

    assert_eq!(missing(&thresholds, &lines, "quick"), vec!["p7.b@quick"]);
    assert_eq!(missing(&thresholds, &lines, "full"), vec!["p7.a@full"]);
    assert!(missing(&thresholds, &[], "eval").is_empty());
}

#[test]
fn thresholds_round_trip_and_validation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("thresholds.json");
    let mut t = th(100.0, Better::Lower, 0.1);
    t.unit = "ms".to_owned();
    let mut thresholds = Thresholds::new();
    thresholds.insert("p7.a@full".to_owned(), t.clone());
    write_thresholds(&path, &thresholds).expect("write");
    let got = load_thresholds(&path).expect("load");
    assert_eq!(got.get("p7.a@full"), Some(&t));

    let bad = dir.path().join("bad.json");
    sw_tools_core::atomic::write_atomic(
        &bad,
        br#"{"p7.a@full":{"limit":1,"better":"sideways"}}"#,
        0o600,
        0o700,
    )
    .expect("write");
    assert!(load_thresholds(&bad).is_err());
    sw_tools_core::atomic::write_atomic(
        &bad,
        br#"{"p7.a@full":{"limit":1,"better":"lower","noise":1}}"#,
        0o600,
        0o700,
    )
    .expect("write");
    assert!(load_thresholds(&bad).is_err());
    sw_tools_core::atomic::write_atomic(
        &bad,
        br#"{"p7.a":{"limit":1,"better":"lower"}}"#,
        0o600,
        0o700,
    )
    .expect("write");
    assert!(load_thresholds(&bad).is_err());
}

#[test]
fn check_holds_line_to_hosts_own_limit() {
    let mut shared = th(10.0, Better::Lower, 0.5);
    shared.unit = "ms".to_owned();
    let mut thresholds = Thresholds::new();
    thresholds.insert("p7.shared@quick".to_owned(), shared);
    thresholds.insert("p7.own@quick".to_owned(), darwin_own());

    let cases = [
        (
            on_host(make_line("p7.shared", "quick", 20.0), "linux"),
            "linux",
            Status::Fail,
            "",
            10.0,
        ),
        (
            on_host(make_line("p7.shared", "quick", 20.0), "darwin"),
            "darwin",
            Status::Fail,
            "",
            10.0,
        ),
        (
            on_host(make_line("p7.shared", "quick", 14.0), "darwin"),
            "darwin",
            Status::Pass,
            "",
            10.0,
        ),
        (
            on_host(make_line("p7.own", "quick", 25.0), "darwin"),
            "linux",
            Status::Pass,
            "darwin",
            20.0,
        ),
        (
            on_host(make_line("p7.own", "quick", 31.0), "darwin"),
            "darwin",
            Status::Fail,
            "darwin",
            20.0,
        ),
        (
            on_host(make_line("p7.own", "quick", 25.0), "linux"),
            "darwin",
            Status::Fail,
            "",
            10.0,
        ),
        (
            make_line("p7.own", "quick", 25.0),
            "darwin",
            Status::Pass,
            "darwin",
            20.0,
        ),
        (
            make_line("p7.own", "quick", 25.0),
            "linux",
            Status::Fail,
            "",
            10.0,
        ),
    ];
    for (line, fallback, want_status, want_host, want_limit) in cases {
        let got = check(&thresholds, &[line], fallback);
        assert_eq!(got.len(), 1);
        let v = &got[0];
        assert_eq!(
            (v.status, v.host.as_str(), v.threshold.limit),
            (want_status, want_host, want_limit)
        );
        assert!(v.threshold.hosts.is_empty());
    }
}

#[test]
fn load_thresholds_refuses_bad_host_limit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let check_refused = |name: &str, mut t: Threshold, needle: &str| {
        let p = dir.path().join(format!("{name}.json"));
        let mut map = Thresholds::new();
        map.insert(
            "p7.own@quick".to_owned(),
            std::mem::replace(&mut t, darwin_own()),
        );
        write_thresholds(&p, &map).expect("write");
        let err = load_thresholds(&p).expect_err(name).to_string();
        assert!(err.contains(needle), "{name}: got {err:?}, want {needle:?}");
    };

    let mut t = darwin_own();
    t.hosts.get_mut("darwin").expect("d").limit = 200.0;
    check_refused("above-target", t, "looser than the design target 250");

    let mut t = darwin_own();
    t.hosts.get_mut("darwin").expect("d").limit = 170.0;
    check_refused("band-past-target", t, "looser than the design target 250");

    let mut t = darwin_own();
    let d = t.hosts["darwin"].clone();
    t.hosts.insert("mac".to_owned(), d);
    check_refused("unknown-host", t, "none of darwin, linux, linux/throttled");

    let mut t = darwin_own();
    t.hosts.get_mut("darwin").expect("d").reason = " ".to_owned();
    check_refused("no-reason", t, "needs a reason");

    let mut t = darwin_own();
    t.hosts.get_mut("darwin").expect("d").finding = "165".to_owned();
    check_refused("bad-finding", t, "F and a number");

    let mut t = darwin_own();
    t.hosts.get_mut("darwin").expect("d").noise = 1.0;
    check_refused("noise-one", t, "noise must be a fraction");

    // Accepted cases
    let mut ok = darwin_own();
    ok.hosts.get_mut("darwin").expect("d").limit = 250.0 / 1.5;
    let p = dir.path().join("at-target.json");
    let mut map = Thresholds::new();
    map.insert("p7.own@quick".to_owned(), ok);
    write_thresholds(&p, &map).expect("write");
    load_thresholds(&p).expect("at target should load");
}

#[test]
fn ratchet_moves_limit_of_host_it_ran_on() {
    let mut base = darwin_own();
    base.limit = 40.0;
    let mut thresholds = Thresholds::new();
    thresholds.insert("p7.own@quick".to_owned(), base);

    let (mac, changes) = ratchet(
        &thresholds,
        &[on_host(make_line("p7.own", "quick", 8.0), "darwin")],
        "linux",
    );
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].host, "darwin");
    assert_eq!(changes[0].from, 20.0);
    assert_eq!(changes[0].to, 12.0);
    assert_eq!(mac["p7.own@quick"].limit, 40.0);
    assert_eq!(mac["p7.own@quick"].hosts["darwin"].limit, 12.0);
    assert_eq!(mac["p7.own@quick"].hosts["darwin"].finding, "F165");
    assert_eq!(thresholds["p7.own@quick"].hosts["darwin"].limit, 20.0);

    let (linux, changes) = ratchet(&thresholds, &[make_line("p7.own", "quick", 8.0)], "linux");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].host, "");
    assert_eq!(linux["p7.own@quick"].limit, 12.0);
    assert_eq!(linux["p7.own@quick"].hosts["darwin"].limit, 20.0);

    let (floored, _) = ratchet(
        &thresholds,
        &[on_host(make_line("p7.own", "quick", 1.0), "darwin")],
        "darwin",
    );
    assert_eq!(floored["p7.own@quick"].hosts["darwin"].limit, 10.0);
}

#[test]
fn repo_thresholds_hold_host_limits_and_compute_brief_budgets() {
    let path = repo_root().join("tools/testdata/scorecard/thresholds.json");
    let thresholds = load_thresholds(&path).expect("load repo thresholds");
    for (key, threshold) in &thresholds {
        if !threshold.hosts.is_empty() {
            assert_ne!(
                threshold.target, 0.0,
                "{key} keeps host limit without target"
            );
        }
        if let Some((metric, run)) = key.split_once('@')
            && (metric.starts_with("p7.transport.") || metric.starts_with("p7.core.view."))
            && (run == RUN_QUICK || run == RUN_FULL)
        {
            assert_ne!(threshold.target, 0.0, "{key} records no design target");
        }
    }

    for (metric, max_limit) in [
        (METRIC_COMPUTE_BRIEF_BYTES_150_PROVIDERS, 2048.0),
        (METRIC_COMPUTE_BRIEF_BYTES_DEFAULT, 1536.0),
    ] {
        let key = format!("{metric}@{RUN_RUST}");
        let lim = thresholds
            .get(&key)
            .expect("missing compute brief threshold");
        assert_eq!(lim.unit, "bytes");
        assert_eq!(lim.better, Better::Lower);
        assert_eq!(lim.noise, 0.0);
        assert!(lim.limit > 0.0 && lim.limit <= max_limit);

        let at = Line {
            metric: metric.to_owned(),
            run: RUN_RUST.to_owned(),
            value: lim.limit,
            unit: "bytes".to_owned(),
            stat: "value".to_owned(),
            n: 1,
            ..Line::default()
        };
        let mut over = at.clone();
        over.value = lim.limit + 1.0;
        let mut under = at.clone();
        under.value = lim.limit - 100.0;

        assert_eq!(check(&thresholds, &[at], "linux")[0].status, Status::Pass);
        let over_v = check(&thresholds, &[over.clone()], "linux");
        assert_eq!(over_v[0].status, Status::Fail);
        assert_eq!(over_v[0].cause, Some(Cause::PastLimit));

        let (tight, changes) = ratchet(&thresholds, &[under], "linux");
        assert_eq!(changes.len(), 1);
        assert!(tight[&key].limit < lim.limit);
        assert!(ratchet(&thresholds, &[over], "linux").1.is_empty());
    }
}

#[test]
fn best_of_three_and_dev_loop_smoke() {
    let mut thresholds = Thresholds::new();
    thresholds.insert("p7.lat@quick".to_owned(), th(10.0, Better::Lower, 0.5));
    thresholds.insert("p7.lat@full".to_owned(), th(10.0, Better::Lower, 0.5));
    thresholds.insert("quality.n@quick".to_owned(), th(5.0, Better::Lower, 0.0));
    thresholds.insert(
        "devloop.smoke@dev-loop".to_owned(),
        th(3000.0, Better::Lower, 0.5),
    );

    let mut c1 = with_attempt(make_line("quality.n", "quick", 4.0), 1);
    c1.unit = "count".to_owned();
    let mut c2 = with_attempt(make_line("quality.n", "quick", 6.0), 2);
    c2.unit = "count".to_owned();

    let lines = vec![
        with_attempt(make_line("p7.lat", "quick", 30.0), 1),
        c1,
        make_line("p7.lat", "full", 9.0),
        with_attempt(make_line("p7.lat", "quick", 9.0), 2),
        c2,
        make_line("p7.lat", "full", 31.0),
        with_attempt(make_line("p7.lat", "quick", 14.0), 3),
        with_attempt(make_line("devloop.smoke", RUN_DEV_LOOP, 9000.0), 1),
        with_attempt(make_line("devloop.smoke", RUN_DEV_LOOP, 2900.0), 2),
    ];
    let got: BTreeMap<_, _> = check(&thresholds, &lines, "linux")
        .into_iter()
        .map(|v| (v.line.key(), v))
        .collect();
    let q = &got["p7.lat@quick"];
    assert_eq!(q.status, Status::Pass);
    assert_eq!(q.line.value, 9.0);
    assert_eq!(q.line.attempt, 2);
    assert_eq!(q.runs, vec![30.0, 9.0, 14.0]);

    assert_eq!(got["p7.lat@full"].status, Status::Fail);
    assert!(got["p7.lat@full"].runs.is_empty());
    assert_eq!(got["quality.n@quick"].status, Status::Fail);
    assert!(got["quality.n@quick"].runs.is_empty());
    assert_eq!(got["devloop.smoke@dev-loop"].status, Status::Pass);
    assert_eq!(got["devloop.smoke@dev-loop"].line.value, 2900.0);

    let mut rth = Thresholds::new();
    rth.insert("p7.lat@quick".to_owned(), th(40.0, Better::Lower, 0.5));
    let (next, changes) = ratchet(&rth, &lines, "linux");
    assert_eq!(changes.len(), 1);
    assert_eq!(next["p7.lat@quick"].limit, 13.5);
}

#[test]
fn ram_disk_latency_fails_and_throttled_runner_and_retry() {
    let mut thresholds = Thresholds::new();
    for k in [
        "p7.tmpfs@quick",
        "p7.ramfs@full",
        "p7.ext4@quick",
        "p7.apfs@quick",
        "p7.none@quick",
    ] {
        thresholds.insert(k.to_owned(), th(10.0, Better::Lower, 0.5));
    }
    let lines = vec![
        with_stores(make_line("p7.tmpfs", "quick", 1.0), "tmpfs"),
        with_stores(make_line("p7.ramfs", "full", 1.0), "ramfs"),
        with_stores(make_line("p7.ext4", "quick", 1.0), "ext4"),
        with_stores(make_line("p7.apfs", "quick", 1.0), "apfs"),
        make_line("p7.none", "quick", 1.0),
    ];
    let verdicts = check(&thresholds, &lines, "linux");
    let map: BTreeMap<_, _> = verdicts
        .iter()
        .map(|v| (v.line.key(), (v.status, v.cause)))
        .collect();
    assert_eq!(
        map["p7.tmpfs@quick"],
        (Status::Fail, Some(Cause::OnRAMDisk))
    );
    assert_eq!(map["p7.ramfs@full"], (Status::Fail, Some(Cause::OnRAMDisk)));
    assert_eq!(map["p7.ext4@quick"], (Status::Pass, None));
    assert_eq!(map["p7.apfs@quick"], (Status::Pass, None));
    assert_eq!(map["p7.none@quick"], (Status::Pass, None));
    assert!(retry(&verdicts).is_empty());

    let (_, changes) = ratchet(&thresholds, &lines, "linux");
    assert_eq!(changes.len(), 3);
    assert!(
        !changes
            .iter()
            .any(|c| c.key == "p7.tmpfs@quick" || c.key == "p7.ramfs@full")
    );

    // Throttled runner
    let mut r_th = Thresholds::new();
    r_th.insert("p7.runner@quick".to_owned(), runner_own());
    let mut linux_only = runner_own();
    linux_only.hosts.remove("linux/throttled");
    r_th.insert("p7.linux@quick".to_owned(), linux_only);

    let v = &check(
        &r_th,
        &[throttled(
            make_line("p7.runner", "quick", 50.0),
            "throttled",
            4.0,
        )],
        "linux",
    )[0];
    assert_eq!(
        (v.status, v.host.as_str(), v.threshold.limit),
        (Status::Pass, "linux/throttled", 40.0)
    );
    let v = &check(
        &r_th,
        &[throttled(
            make_line("p7.runner", "quick", 61.0),
            "throttled",
            4.0,
        )],
        "linux",
    )[0];
    assert_eq!(
        (v.status, v.host.as_str(), v.threshold.limit),
        (Status::Fail, "linux/throttled", 40.0)
    );
    let v = &check(
        &r_th,
        &[throttled(
            make_line("p7.linux", "quick", 25.0),
            "throttled",
            4.0,
        )],
        "linux",
    )[0];
    assert_eq!(
        (v.status, v.host.as_str(), v.threshold.limit),
        (Status::Pass, "linux", 20.0)
    );
    let v = &check(
        &r_th,
        &[throttled(make_line("p7.runner", "quick", 50.0), "", 4.0)],
        "linux",
    )[0];
    assert_eq!(
        (v.status, v.host.as_str(), v.threshold.limit),
        (Status::Fail, "linux", 20.0)
    );
    let v = &check(
        &r_th,
        &[throttled(
            make_line("p7.runner", "quick", 50.0),
            "throttled",
            0.0,
        )],
        "linux",
    )[0];
    assert_eq!(
        (v.status, v.host.as_str(), v.threshold.limit),
        (Status::Fail, "linux", 20.0)
    );

    let notes = throttle_notes(&[
        throttled(make_line("p7.a", "quick", 1.0), "", 4.0),
        throttled(make_line("p7.a", "quick", 1.0), "", 4.0),
        throttled(make_line("p7.a", "quick", 1.0), "throttled", 4.0),
    ]);
    assert_eq!(
        notes,
        vec![
            "2 line(s) ran under a CPU quota of 4 CPUs and declare no runner (SOMEWHERE_SCORECARD_RUNNER); they are held to the unthrottled limits"
        ]
    );
    let notes = throttle_notes(&[throttled(make_line("p7.a", "quick", 1.0), "throttled", 0.0)]);
    assert_eq!(
        notes,
        vec![
            "1 line(s) declare the throttled runner but ran under no CPU quota; they are held to the unthrottled limits"
        ]
    );

    // Unknown runner rejected
    let dir = tempfile::tempdir().expect("tempdir");
    assert!(
        append_lines(
            &dir.path().join("s.jsonl"),
            &[throttled(make_line("p7.runner", "quick", 1.0), "slow", 4.0)]
        )
        .is_err()
    );

    let fs_name = filesystem_of(dir.path());
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        assert!(!fs_name.is_empty());
    }
}

#[test]
fn scorecard_go_counter_files_count_no_mark() {
    let dir = repo_root().join("tools/internal/scorecard");
    for name in [
        "marks.go",
        "rustlex.go",
        "swiftlex.go",
        "polls.go",
        "marks_test.go",
    ] {
        let text = fs::read(dir.join(name)).expect("read go file");
        let mut counts = BTreeMap::new();
        count_marks(name, &text, &mut counts).expect("count_marks");
        assert!(counts.is_empty(), "{name}: counted {counts:?}");
    }
}
