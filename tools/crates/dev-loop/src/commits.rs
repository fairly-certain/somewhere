//! Fix-commit review loading and 7-day repair-commit share calculation.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::LazyLock;

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use regex::Regex;
use serde::Deserialize;
use sw_scorecard::Line;

use crate::DevLoopError;
use crate::measure::GitFn;

/// Metric counting static-catchable fix commits in the newest defect review.
pub(crate) const METRIC_CATCHABLE: &str = "devloop.fix.static_catchable";
/// Metric reporting the share of fix and test commits in the 7-day window.
pub(crate) const METRIC_REPAIR_SHARE: &str = "devloop.commits.fix_test_share";
/// Default committed defect-reviews file relative to the repository root.
pub(crate) const DEFAULT_REVIEWS: &str = "tools/testdata/scorecard/defect-reviews.json";

/// Span (7 days) counted by [`commit_share`].
pub(crate) const SHARE_WINDOW: SignedDuration = SignedDuration::from_hours(7 * 24);

static REPAIR_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(fix|test)(\([^)]*\))?!?:").unwrap_or_else(|_| unreachable!()));

/// One classification of fix commits by the defect class a static check could catch.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Review {
    pub(crate) date: String,
    pub(crate) method: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) window_days: i64,
    pub(crate) fix_commits: i64,
    pub(crate) catchable: i64,
    pub(crate) classes: BTreeMap<String, i64>,
}

/// Parses a `YYYY-MM-DD` date string into UTC midnight [`Timestamp`].
pub(crate) fn parse_date_only_utc(s: &str) -> Result<Timestamp, DevLoopError> {
    let date: Date = s
        .parse()
        .map_err(|e| DevLoopError::msg(format!("invalid date {s:?}: {e}")))?;
    let zdt = date
        .at(0, 0, 0, 0)
        .to_zoned(TimeZone::UTC)
        .map_err(|e| DevLoopError::msg(format!("invalid UTC date {s:?}: {e}")))?;
    Ok(zdt.timestamp())
}

/// Reads the reviews JSON file and returns the newest review by date after checking agreement.
pub(crate) fn newest_review(path: &Path) -> Result<Review, DevLoopError> {
    let data =
        std::fs::read(path).map_err(|e| DevLoopError::msg(format!("{}: {e}", path.display())))?;
    let mut de = serde_json::Deserializer::from_slice(&data);
    let all: Vec<Review> = Vec::deserialize(&mut de)
        .map_err(|e| DevLoopError::msg(format!("{}: {e}", path.display())))?;
    de.end()
        .map_err(|e| DevLoopError::msg(format!("{}: {e}", path.display())))?;
    let newest = all
        .into_iter()
        .max_by(|a, b| a.date.cmp(&b.date))
        .ok_or_else(|| DevLoopError::msg(format!("{}: no review", path.display())))?;
    let sum: i64 = newest.classes.values().sum();
    if newest.method.trim().is_empty() {
        return Err(DevLoopError::msg(format!(
            "{}: the review of {} states no method",
            path.display(),
            newest.date
        )));
    }
    if newest.catchable > newest.fix_commits {
        return Err(DevLoopError::msg(format!(
            "{}: the review of {} counts {} catchable of {} fix commits",
            path.display(),
            newest.date,
            newest.catchable,
            newest.fix_commits
        )));
    }
    if sum != newest.catchable {
        return Err(DevLoopError::msg(format!(
            "{}: the classes of the review of {} add up to {sum}, not its {} catchable",
            path.display(),
            newest.date,
            newest.catchable
        )));
    }
    Ok(newest)
}

/// Counts fix/test commits and total commits in the 7-day window ending at `commit`.
pub(crate) fn commit_share(
    git: &mut GitFn<'_>,
    log: &mut dyn Write,
    commit: &str,
    short: &str,
) -> Result<Line, DevLoopError> {
    let shallow = git(&["rev-parse", "--is-shallow-repository"])?;
    if shallow.trim() != "false" {
        return Err(DevLoopError::msg(
            "the repository is a shallow clone, so its history may miss commits of the window; fetch with --unshallow",
        ));
    }
    let end_str = git(&["log", "-1", "--format=%ct", commit])?;
    let end_secs: i64 = end_str
        .trim()
        .parse()
        .map_err(|e| DevLoopError::msg(format!("the commit time of {commit}: {e}")))?;
    let end = Timestamp::from_second(end_secs)
        .map_err(|e| DevLoopError::msg(format!("the commit time of {commit}: {e}")))?;
    let log_out = git(&["log", "--no-merges", "--format=%ct %s", commit])?;
    let (repair, total) = repair_share(&log_out, end)?;
    if total == 0 {
        return Err(DevLoopError::msg(format!(
            "no commit in the 7 days to {short}, so there is no share to record"
        )));
    }
    let _ = writeln!(
        log,
        "sw-dev-loop: {repair} of {total} commits in the 7 days to {short} are fix or test commits"
    );
    let share = (1000.0 * (repair as f64) / (total as f64)).round() / 10.0;
    Ok(Line {
        metric: METRIC_REPAIR_SHARE.to_owned(),
        value: share,
        unit: "percent".to_owned(),
        stat: "value".to_owned(),
        n: total,
        ..Line::default()
    })
}

/// Counts fix and test commits and total commits in `(end - 7d, end]` from `%ct %s` log lines.
pub(crate) fn repair_share(log: &str, end: Timestamp) -> Result<(i64, i64), DevLoopError> {
    let start = end
        .checked_sub(SHARE_WINDOW)
        .map_err(|e| DevLoopError::msg(format!("window start: {e}")))?;
    let mut repair = 0i64;
    let mut total = 0i64;
    for line in log.split('\n') {
        if line.is_empty() {
            continue;
        }
        let (stamp, subject) = line.split_once(' ').unwrap_or((line, ""));
        let secs: i64 = stamp
            .parse()
            .map_err(|e| DevLoopError::msg(format!("git log line {line:?}: {e}")))?;
        let at = Timestamp::from_second(secs)
            .map_err(|e| DevLoopError::msg(format!("git log line {line:?}: {e}")))?;
        if at <= start || at > end {
            continue;
        }
        total += 1;
        if REPAIR_PREFIX.is_match(subject) {
            repair += 1;
        }
    }
    Ok((repair, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{commit_line, end_time, repo_root, write_reviews};

    #[test]
    fn repair_share_counts_fix_and_test_commits_in_the_window() {
        let end = end_time();
        let h = |n| SignedDuration::from_hours(n);
        let log = format!(
            "{}{}{}{}{}{}{}{}",
            commit_line(end + h(1), "fix: after the commit"),
            commit_line(end, "fix(stack): at the commit"),
            commit_line(end - h(1), "test: a test"),
            commit_line(end - h(2), "feat!: a feature"),
            commit_line(end - h(3), "docs(dev-loop): a fix: in the subject"),
            commit_line(end - h(4), "fixup: not a fix"),
            commit_line(
                end - SHARE_WINDOW + SignedDuration::from_secs(1),
                "test(gates)!: the oldest in the window"
            ),
            commit_line(end - SHARE_WINDOW, "fix: on the window's start, outside it"),
        );
        let (repair, total) = repair_share(&log, end).expect("repair_share");
        assert_eq!((repair, total), (3, 6));
        assert!(repair_share("yesterday fix: x\n", end).is_err());
    }

    #[test]
    fn newest_review_is_the_latest_date_and_its_counts_must_agree() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_reviews(
            &dir,
            r#"[
                {"date": "2026-11-30", "method": "m", "window_days": 30, "fix_commits": 300, "catchable": 40, "classes": {"a": 30, "b": 10}},
                {"date": "2026-11-16", "method": "m", "window_days": 30, "fix_commits": 441, "catchable": 95, "classes": {"a": 95}}
            ]"#,
        );
        let r = newest_review(Path::new(&path)).expect("newest_review");
        assert_eq!(r.date, "2026-11-30");
        assert_eq!(r.catchable, 40);

        for (name, text) in [
            (
                "classes",
                r#"[{"date": "2026-11-16", "method": "m", "fix_commits": 441, "catchable": 95, "classes": {"a": 94}}]"#,
            ),
            (
                "method",
                r#"[{"date": "2026-11-16", "method": " ", "fix_commits": 441, "catchable": 95, "classes": {"a": 95}}]"#,
            ),
            (
                "too many",
                r#"[{"date": "2026-11-16", "method": "m", "fix_commits": 9, "catchable": 10, "classes": {"a": 10}}]"#,
            ),
            ("empty", "[]"),
            (
                "unknown",
                r#"[{"date": "2026-11-16", "method": "m", "fix_commits": 441, "catchable": 0, "classes": {}, "extra": 1}]"#,
            ),
            ("malformed", "{"),
        ] {
            let p = write_reviews(&dir, text);
            assert!(
                newest_review(Path::new(&p)).is_err(),
                "{name}: review was accepted"
            );
        }
    }

    #[test]
    fn repository_reviews_read() {
        let path = repo_root().join(DEFAULT_REVIEWS);
        let r = newest_review(&path).expect("repo reviews");
        assert!(r.date.as_str() >= "2026-11-16");
    }
}
