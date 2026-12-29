//! Core `measure` orchestration and external-dependency seam for `sw-dev-loop`.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use sw_scorecard::{
    Line, METRIC_KNOWN_FAILURES, RUN_DEV_LOOP, findings_for, known_failures_beside,
    load_known_failures, load_thresholds,
};

use crate::DevLoopError;
use crate::commits::{METRIC_CATCHABLE, commit_share, newest_review, parse_date_only_utc};
use crate::lands::parallel_work;
use crate::marks::mark_lines;
use crate::polls::poll_lines;
use crate::smoke::smoke_times;
use crate::suites::{SuiteReports, suite_lines};
use crate::testlines::test_lines;

/// Default committed thresholds file relative to the repository root.
pub(crate) const DEFAULT_THRESHOLDS: &str = "tools/testdata/scorecard/thresholds.json";

/// Callback that restores the family crate file after a smoke edit.
pub(crate) type RestoreFn = Box<dyn FnOnce() -> Result<(), DevLoopError>>;
/// Callback that edits the family crate file for the one-line smoke timing.
pub(crate) type EditFn<'a> = dyn FnMut() -> Result<RestoreFn, DevLoopError> + 'a;
/// Callback that removes a leftover smoke edit line, returning whether one was found.
pub(crate) type UneditFn<'a> = dyn FnMut() -> Result<bool, DevLoopError> + 'a;
/// Callback that runs a single timed `make smoke` invocation.
pub(crate) type SmokeFn<'a> = dyn FnMut() -> Result<Duration, DevLoopError> + 'a;
/// Callback that runs `git <args>` and returns raw stdout.
pub(crate) type GitFn<'a> = dyn FnMut(&[&str]) -> Result<String, DevLoopError> + 'a;
/// Callback that reads a tracked file by repository-relative slash path, returning `None` if deleted.
pub(crate) type ReadFn<'a> = dyn Fn(&str) -> Result<Option<Vec<u8>>, DevLoopError> + 'a;
/// Callback reporting whether a suite metric has an entry in thresholds.
pub(crate) type TrackedFn = dyn Fn(&str) -> bool;

/// External inputs required to run [`measure`].
pub(crate) struct Deps<'a> {
    pub(crate) known: i64,
    pub(crate) lands: &'a str,
    pub(crate) suites: &'a SuiteReports,
    pub(crate) tracked: Option<&'a TrackedFn>,
    pub(crate) git: &'a mut GitFn<'a>,
    pub(crate) read: &'a ReadFn<'a>,
    pub(crate) smoke: &'a mut SmokeFn<'a>,
    pub(crate) edit: &'a mut EditFn<'a>,
    pub(crate) unedit: &'a mut UneditFn<'a>,
    pub(crate) log: &'a mut dyn Write,
}

/// Reads the known-failures list beside `thresholds`, verifying open findings and that every
/// entry names a metric with a threshold.
pub(crate) fn known_failures(thresholds: &str) -> Result<usize, DevLoopError> {
    let th_path = Path::new(thresholds);
    let th = load_thresholds(th_path)?;
    let known_path = known_failures_beside(th_path);
    let findings_path = findings_for(&known_path);
    let known = load_known_failures(&known_path, &findings_path)?;
    known.validate(&th)?;
    Ok(known.len())
}

/// Measures every development-loop metric at `commit` with `smoke_runs` runs of `make smoke`.
///
/// Returned lines carry `run = "dev-loop"` and `commit = short`, and are not yet stamped with
/// host, OS, runner, CPU quota, or current wall-clock time.
pub(crate) fn measure(
    d: &mut Deps<'_>,
    commit: &str,
    reviews_path: &str,
    smoke_runs: usize,
) -> Result<Vec<Line>, DevLoopError> {
    let rev = format!("{commit}^{{commit}}");
    let short = (d.git)(&["rev-parse", "--short", &rev])?.trim().to_owned();
    let review = newest_review(Path::new(reviews_path))?;
    let at = parse_date_only_utc(&review.date)?;

    let mut lines = vec![Line {
        metric: METRIC_CATCHABLE.to_owned(),
        value: review.catchable as f64,
        unit: "count".to_owned(),
        stat: "value".to_owned(),
        n: review.fix_commits,
        at,
        ..Line::default()
    }];

    lines.push(commit_share(d.git, d.log, commit, &short)?);

    if smoke_runs > 0 {
        let timed = smoke_times(d.git, d.smoke, d.edit, d.unedit, d.log, commit, smoke_runs)?;
        lines.extend(timed);
    }

    lines.extend(mark_lines(d.git, d.read, d.log)?);
    lines.extend(poll_lines(d.git, d.read, d.log)?);
    lines.push(Line {
        metric: METRIC_KNOWN_FAILURES.to_owned(),
        value: d.known as f64,
        unit: "count".to_owned(),
        stat: "value".to_owned(),
        n: 1,
        ..Line::default()
    });
    lines.extend(test_lines(d.git, d.read, d.log)?);
    lines.extend(suite_lines(d.suites, d.tracked, Some(d.log))?);
    lines.extend(parallel_work(d.lands, d.git, d.log, commit, &short)?);

    for line in &mut lines {
        line.run = RUN_DEV_LOOP.to_owned();
        line.commit.clone_from(&short);
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use sw_scorecard::{
        Better, METRIC_POLLS_GO, Status, bound_metrics, check, exempt_metrics, mark_metrics,
    };

    use super::*;
    use crate::commits::METRIC_REPAIR_SHARE;
    use crate::lands::{METRIC_FAULTS, METRIC_PARALLEL};
    use crate::smoke::{
        METRIC_SMOKE_FAMILY, METRIC_SMOKE_FAMILY_RERUN, METRIC_SMOKE_NONE, METRIC_SMOKE_NONE_RERUN,
    };
    use crate::suites::{SUITE_PREFIX, SUITE_SUFFIX};
    use crate::test_support::{
        FakeRepo, MEASURED, baseline_reviews, commit_line, end_time, no_edit_fn, no_read, no_smoke,
        no_unedit, one_commit, repo_root,
    };
    use crate::testlines::{
        METRIC_COUNT_GATES, METRIC_COUNT_GO, METRIC_COUNT_RUST, METRIC_LINES_GATES,
        METRIC_LINES_GO, METRIC_LINES_RUST,
    };

    fn base_metrics() -> Vec<&'static str> {
        vec![
            METRIC_CATCHABLE,
            METRIC_REPAIR_SHARE,
            METRIC_SMOKE_NONE,
            METRIC_SMOKE_NONE_RERUN,
            METRIC_SMOKE_FAMILY,
            METRIC_SMOKE_FAMILY_RERUN,
            METRIC_PARALLEL,
            METRIC_FAULTS,
            METRIC_KNOWN_FAILURES,
        ]
    }

    fn test_metric_names() -> Vec<&'static str> {
        vec![
            METRIC_LINES_RUST,
            METRIC_LINES_GO,
            METRIC_LINES_GATES,
            METRIC_COUNT_RUST,
            METRIC_COUNT_GO,
            METRIC_COUNT_GATES,
        ]
    }

    #[test]
    fn share_refuses_an_empty_window_and_a_shallow_clone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reviews = baseline_reviews(&dir);
        let outside = commit_line(
            end_time() - jiff::SignedDuration::from_hours(8 * 24),
            "fix: old",
        );
        let suites = SuiteReports::default();

        for (name, repo) in [
            (
                "empty window",
                FakeRepo {
                    log: outside,
                    ..FakeRepo::default()
                },
            ),
            ("no history", FakeRepo::default()),
            (
                "shallow",
                FakeRepo {
                    log: one_commit(),
                    shallow: true,
                    ..FakeRepo::default()
                },
            ),
        ] {
            let mut git = repo.git_fn();
            let mut smoke = no_smoke();
            let mut edit = no_edit_fn();
            let mut unedit = no_unedit();
            let mut log = Vec::new();
            let mut d = Deps {
                known: 0,
                lands: "",
                suites: &suites,
                tracked: None,
                git: &mut git,
                read: &no_read,
                smoke: &mut smoke,
                edit: &mut edit,
                unedit: &mut unedit,
                log: &mut log,
            };
            assert!(measure(&mut d, "HEAD", &reviews, 0).is_err(), "{name}");
        }

        let repo = FakeRepo {
            log: one_commit(),
            ..FakeRepo::default()
        };
        let mut git = repo.git_fn();
        let mut smoke = no_smoke();
        let mut edit = no_edit_fn();
        let mut unedit = no_unedit();
        let mut log = Vec::new();
        let mut d = Deps {
            known: 0,
            lands: "",
            suites: &suites,
            tracked: None,
            git: &mut git,
            read: &no_read,
            smoke: &mut smoke,
            edit: &mut edit,
            unedit: &mut unedit,
            log: &mut log,
        };
        assert!(measure(&mut d, "HEAD", &reviews, 0).is_ok());
    }

    #[test]
    fn measure_writes_every_line_and_undoes_the_edit_each_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reviews = baseline_reviews(&dir);
        let h = |n| jiff::SignedDuration::from_hours(n);
        let end = end_time();
        let log_text = format!(
            "{}{}{}",
            commit_line(end, "fix: a"),
            commit_line(end - h(1), "docs: b"),
            commit_line(end - h(2), "feat: c"),
        );
        let repo = FakeRepo {
            log: log_text,
            ..FakeRepo::default()
        };
        let edited = std::rc::Rc::new(Cell::new(false));
        let mut took = Duration::ZERO;
        let mut seen = Vec::new();
        let mut git = repo.git_fn();
        let edited_smoke = std::rc::Rc::clone(&edited);
        let mut smoke = || {
            seen.push(if edited_smoke.get() {
                "edited"
            } else {
                "clean"
            });
            took += Duration::from_secs(1);
            Ok(took)
        };
        let edited_edit = std::rc::Rc::clone(&edited);
        let mut edit = || {
            edited_edit.set(true);
            let edited_restore = std::rc::Rc::clone(&edited_edit);
            Ok(Box::new(move || {
                edited_restore.set(false);
                Ok(())
            }) as RestoreFn)
        };
        let mut unedit = no_unedit();
        let mut log = Vec::new();
        let suites = SuiteReports::default();
        let mut d = Deps {
            known: 0,
            lands: "",
            suites: &suites,
            tracked: None,
            git: &mut git,
            read: &no_read,
            smoke: &mut smoke,
            edit: &mut edit,
            unedit: &mut unedit,
            log: &mut log,
        };
        let lines = measure(&mut d, "HEAD", &reviews, 2).expect("measure");
        assert_eq!(
            seen.join(" "),
            "clean clean edited edited clean clean edited edited"
        );
        assert!(!edited.get());

        let got: Vec<String> = lines
            .iter()
            .map(|l| {
                assert_eq!(l.run, RUN_DEV_LOOP);
                assert_eq!(l.commit, &MEASURED[..8]);
                format!("{}={}#{}", l.metric, crate::fmt_g(l.value), l.attempt)
            })
            .collect();
        let mut want: Vec<String> = vec![
            format!("{METRIC_CATCHABLE}=95#0"),
            format!("{METRIC_REPAIR_SHARE}=33.3#0"),
            format!("{METRIC_SMOKE_NONE}=1000#1"),
            format!("{METRIC_SMOKE_NONE_RERUN}=2000#1"),
            format!("{METRIC_SMOKE_FAMILY}=3000#1"),
            format!("{METRIC_SMOKE_FAMILY_RERUN}=4000#1"),
            format!("{METRIC_SMOKE_NONE}=5000#2"),
            format!("{METRIC_SMOKE_NONE_RERUN}=6000#2"),
            format!("{METRIC_SMOKE_FAMILY}=7000#2"),
            format!("{METRIC_SMOKE_FAMILY_RERUN}=8000#2"),
        ];
        for m in mark_metrics()
            .into_iter()
            .chain(exempt_metrics())
            .chain(bound_metrics())
            .chain(std::iter::once(METRIC_POLLS_GO.to_owned()))
        {
            want.push(format!("{m}=0#0"));
        }
        want.push(format!("{METRIC_KNOWN_FAILURES}=0#0"));
        for m in test_metric_names() {
            want.push(format!("{m}=0#0"));
        }
        want.push(format!("{METRIC_PARALLEL}=1#0"));
        want.push(format!("{METRIC_FAULTS}=0#0"));
        assert_eq!(got, want);
    }

    #[test]
    fn smoke_times_refuse_a_dirty_tree_and_another_head() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reviews = baseline_reviews(&dir);
        let suites = SuiteReports::default();
        let expected_no_smoke = 5
            + mark_metrics().len()
            + exempt_metrics().len()
            + bound_metrics().len()
            + 1
            + test_metric_names().len();

        for (name, repo) in [
            (
                "dirty tree",
                FakeRepo {
                    log: one_commit(),
                    status: " M cli/Makefile\n".to_owned(),
                    ..FakeRepo::default()
                },
            ),
            (
                "another HEAD",
                FakeRepo {
                    log: one_commit(),
                    head: format!("649c0498{}", "0".repeat(32)),
                    ..FakeRepo::default()
                },
            ),
        ] {
            let mut git = repo.git_fn();
            let mut smoke = || {
                panic!("smoke must not run for {name}");
            };
            let mut edit = no_edit_fn();
            let mut unedit = no_unedit();
            let mut log = Vec::new();
            let mut d = Deps {
                known: 0,
                lands: "",
                suites: &suites,
                tracked: None,
                git: &mut git,
                read: &no_read,
                smoke: &mut smoke,
                edit: &mut edit,
                unedit: &mut unedit,
                log: &mut log,
            };
            assert!(measure(&mut d, "b0e17b6c", &reviews, 3).is_err(), "{name}");
            let lines = measure(&mut d, "b0e17b6c", &reviews, 0).expect(name);
            assert_eq!(lines.len(), expected_no_smoke, "{name}");
        }
    }

    #[test]
    fn smoke_times_fail_with_no_line_and_always_undo_the_edit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reviews = baseline_reviews(&dir);
        let suites = SuiteReports::default();

        for (name, fail_smoke, fail_edit, fail_restore) in [
            ("smoke fails", true, false, false),
            ("edit fails", false, true, false),
            ("restore fails", false, false, true),
        ] {
            let repo = FakeRepo {
                log: one_commit(),
                ..FakeRepo::default()
            };
            let runs = Cell::new(0usize);
            let edited = std::rc::Rc::new(Cell::new(false));
            let mut git = repo.git_fn();
            let edited_smoke = std::rc::Rc::clone(&edited);
            let mut smoke = || {
                runs.set(runs.get() + 1);
                if fail_smoke && edited_smoke.get() {
                    return Err(DevLoopError::msg("clippy failed"));
                }
                Ok(Duration::from_secs(1))
            };
            let edited_edit = std::rc::Rc::clone(&edited);
            let mut edit = || {
                if fail_edit {
                    return Err(DevLoopError::msg("read-only"));
                }
                edited_edit.set(true);
                let edited_restore = std::rc::Rc::clone(&edited_edit);
                Ok(Box::new(move || {
                    if fail_restore {
                        return Err(DevLoopError::msg("disk full"));
                    }
                    edited_restore.set(false);
                    Ok(())
                }) as RestoreFn)
            };
            let mut unedit = no_unedit();
            let mut log = Vec::new();
            let mut d = Deps {
                known: 0,
                lands: "",
                suites: &suites,
                tracked: None,
                git: &mut git,
                read: &no_read,
                smoke: &mut smoke,
                edit: &mut edit,
                unedit: &mut unedit,
                log: &mut log,
            };
            assert!(measure(&mut d, "HEAD", &reviews, 3).is_err(), "{name}");
            assert_eq!(edited.get(), fail_restore, "{name}");
            if fail_edit {
                assert_eq!(runs.get(), 2, "{name}");
            }
        }
    }

    #[test]
    fn repository_thresholds_cover_every_line_and_fail_a_worse_value() {
        let th_path = repo_root().join(DEFAULT_THRESHOLDS);
        let th = load_thresholds(&th_path).expect("load thresholds");
        let suffix = format!("@{RUN_DEV_LOOP}");
        let keys: Vec<String> = th
            .keys()
            .filter_map(|k| k.strip_suffix(&suffix).map(str::to_owned))
            .collect();
        let mut written: Vec<String> = base_metrics().into_iter().map(str::to_owned).collect();
        written.extend(mark_metrics());
        written.extend(exempt_metrics());
        written.extend(bound_metrics());
        written.push(METRIC_POLLS_GO.to_owned());
        written.extend(test_metric_names().into_iter().map(str::to_owned));

        let is_suite = |key: &str| {
            (key.starts_with(&format!("{SUITE_PREFIX}rust."))
                || key.starts_with(&format!("{SUITE_PREFIX}go.")))
                && key.ends_with(SUITE_SUFFIX)
        };
        for key in &keys {
            assert!(
                written.contains(key) || is_suite(key),
                "dev-loop threshold {key} is no metric the command writes"
            );
        }
        for metric in base_metrics()
            .into_iter()
            .map(str::to_owned)
            .chain(exempt_metrics())
            .chain(bound_metrics())
            .chain(std::iter::once(METRIC_POLLS_GO.to_owned()))
        {
            assert!(keys.contains(&metric), "metric {metric} has no threshold");
        }
        for metric in &keys {
            let limit = &th[&format!("{metric}@{RUN_DEV_LOOP}")];
            assert!(
                limit.reason.contains("development-loop-plan.md"),
                "{metric} gives no reason citing development-loop-plan.md"
            );
            let worse = match limit.better {
                Better::Higher => limit.limit * (1.0 - limit.noise) - 1.0,
                Better::Lower => limit.limit * (1.0 + limit.noise) + 1.0,
            };
            let line = Line {
                metric: metric.clone(),
                run: RUN_DEV_LOOP.to_owned(),
                value: worse,
                unit: limit.unit.clone(),
                stat: "value".to_owned(),
                n: 1,
                ..Line::default()
            };
            let verdicts = check(&th, &[line], "linux");
            assert_eq!(
                verdicts[0].status,
                Status::Fail,
                "{metric} = {worse} passed"
            );
        }
    }
}
