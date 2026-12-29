//! Smoke-time measurement and temporary one-line edit/restore of the family crate.

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use sw_scorecard::Line;
use sw_tools_core::atomic::write_atomic;

use crate::measure::{EditFn, GitFn, RestoreFn, SmokeFn, UneditFn};
use crate::{DevLoopError, resolve_under};

/// Metric for smoke time with no change (first run of an attempt).
pub(crate) const METRIC_SMOKE_NONE: &str = "devloop.smoke.no_change";
/// Metric for smoke time with no change (rerun of an attempt).
pub(crate) const METRIC_SMOKE_NONE_RERUN: &str = "devloop.smoke.no_change.rerun";
/// Metric for smoke time with one line added to the family crate (first run of an attempt).
pub(crate) const METRIC_SMOKE_FAMILY: &str = "devloop.smoke.family_line";
/// Metric for smoke time with one line added to the family crate (rerun of an attempt).
pub(crate) const METRIC_SMOKE_FAMILY_RERUN: &str = "devloop.smoke.family_line.rerun";

/// Repository-relative file edited for the one-line smoke measurement.
pub(crate) const FAMILY_FILE: &str = "families/pools/src/lib.rs";

/// One-line comment appended to [`FAMILY_FILE`] during the family-line smoke measurement.
pub(crate) const TIMING_EDIT: &str =
    "// forge-dev-loop: a one-line edit to time smoke; removed when the timing ends\n";

/// Times `make smoke` `runs` times over: twice clean and twice with [`TIMING_EDIT`] appended.
///
/// Refuses a HEAD that does not match `commit` and a dirty working tree. Removes any leftover
/// [`TIMING_EDIT`] left behind by a killed prior run before checking dirtiness.
pub(crate) fn smoke_times(
    git: &mut GitFn<'_>,
    smoke: &mut SmokeFn<'_>,
    edit: &mut EditFn<'_>,
    unedit: &mut UneditFn<'_>,
    log: &mut dyn Write,
    commit: &str,
    runs: usize,
) -> Result<Vec<Line>, DevLoopError> {
    let head = git(&["rev-parse", "HEAD"])?;
    let rev = format!("{commit}^{{commit}}");
    let want = git(&["rev-parse", &rev])?;
    if head.trim() != want.trim() {
        return Err(DevLoopError::msg(format!(
            "the smoke times measure the working tree, which is not {commit}; check it out or pass --smoke=false"
        )));
    }
    let left = unedit().map_err(|e| {
        DevLoopError::msg(format!(
            "remove the timing line a killed run left in {FAMILY_FILE}: {e}"
        ))
    })?;
    if left {
        let _ = writeln!(
            log,
            "sw-dev-loop: removed the timing line a killed run left in {FAMILY_FILE}"
        );
    }
    let status = git(&["status", "--porcelain"])?;
    if !status.trim().is_empty() {
        return Err(DevLoopError::msg(
            "the smoke times need a clean working tree, and this one has changes; commit or set them aside, or pass --smoke=false",
        ));
    }

    let mut lines = Vec::with_capacity(runs * 4);
    for attempt in 1..=runs {
        lines.extend(smoke_run(smoke, edit, log, attempt)?);
    }
    Ok(lines)
}

struct RestoreGuard {
    restore: Option<RestoreFn>,
}

impl RestoreGuard {
    fn new(restore: RestoreFn) -> Self {
        Self {
            restore: Some(restore),
        }
    }

    fn restore_now(&mut self) -> Result<(), DevLoopError> {
        if let Some(f) = self.restore.take() {
            f()
        } else {
            Ok(())
        }
    }
}

impl Drop for RestoreGuard {
    fn drop(&mut self) {
        if let Some(f) = self.restore.take() {
            let _ = f();
        }
    }
}

fn smoke_run(
    smoke: &mut SmokeFn<'_>,
    edit: &mut EditFn<'_>,
    log: &mut dyn Write,
    attempt: usize,
) -> Result<Vec<Line>, DevLoopError> {
    let mut lines = Vec::with_capacity(4);
    for metric in [METRIC_SMOKE_NONE, METRIC_SMOKE_NONE_RERUN] {
        lines.push(run_one(smoke, log, metric, attempt)?);
    }
    let restore = edit()
        .map_err(|e| DevLoopError::msg(format!("add the timing line to {FAMILY_FILE}: {e}")))?;
    let mut guard = RestoreGuard::new(restore);

    let mut edited_res: Result<(), DevLoopError> = Ok(());
    for metric in [METRIC_SMOKE_FAMILY, METRIC_SMOKE_FAMILY_RERUN] {
        match run_one(smoke, log, metric, attempt) {
            Ok(line) => lines.push(line),
            Err(e) => {
                edited_res = Err(e);
                break;
            }
        }
    }

    let restore_res = guard.restore_now();
    match (edited_res, restore_res) {
        (Ok(()), Ok(())) => Ok(lines),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(rerr)) => Err(DevLoopError::msg(format!("restore {FAMILY_FILE}: {rerr}"))),
        (Err(e), Err(rerr)) => Err(DevLoopError::msg(format!(
            "{e}; restore {FAMILY_FILE}: {rerr}"
        ))),
    }
}

fn run_one(
    smoke: &mut SmokeFn<'_>,
    log: &mut dyn Write,
    metric: &str,
    attempt: usize,
) -> Result<Line, DevLoopError> {
    let took = smoke().map_err(|e| DevLoopError::msg(format!("{metric}, run {attempt}: {e}")))?;
    let rounded_tenths = round_duration_100ms(took);
    let _ = writeln!(
        log,
        "sw-dev-loop: {metric}, run {attempt}, took {rounded_tenths}"
    );
    Ok(Line {
        metric: metric.to_owned(),
        value: took.as_millis() as f64,
        unit: "ms".to_owned(),
        stat: "value".to_owned(),
        n: 1,
        attempt: attempt as i64,
        ..Line::default()
    })
}

fn round_duration_100ms(d: Duration) -> String {
    let total_ms = d.as_millis();
    let tenths = (total_ms + 50) / 100;
    let secs = tenths / 10;
    let frac = tenths % 10;
    if frac == 0 {
        format!("{secs}s")
    } else {
        format!("{secs}.{frac}s")
    }
}

/// Returns an edit callback that appends [`TIMING_EDIT`] to `name` inside `dir` and returns a
/// restore callback that writes back the original bytes, permissions, and modification time.
pub(crate) fn append_line(
    dir: &Path,
    name: &str,
) -> impl FnMut() -> Result<RestoreFn, DevLoopError> + use<> {
    let dir = dir.to_path_buf();
    let name = name.to_owned();
    move || {
        let target = resolve_under(&dir, &name)?;
        let meta = std::fs::metadata(&target)
            .map_err(|e| DevLoopError::msg(format!("{}: {e}", target.display())))?;
        let mtime = meta
            .modified()
            .map_err(|e| DevLoopError::msg(format!("{}: {e}", target.display())))?;
        let mode = file_mode(&meta);
        let before = std::fs::read(&target)
            .map_err(|e| DevLoopError::msg(format!("{}: {e}", target.display())))?;
        let mut edited = before.clone();
        edited.extend_from_slice(TIMING_EDIT.as_bytes());
        write_atomic(&target, &edited, mode, 0o755)?;
        let restore_target = target;
        Ok(Box::new(move || {
            write_atomic(&restore_target, &before, mode, 0o755)?;
            let file = File::open(&restore_target)
                .map_err(|e| DevLoopError::msg(format!("{}: {e}", restore_target.display())))?;
            file.set_modified(mtime)
                .map_err(|e| DevLoopError::msg(format!("{}: {e}", restore_target.display())))?;
            Ok(())
        }))
    }
}

/// Returns a callback that removes every copy of [`TIMING_EDIT`] from `name` inside `dir`,
/// returning `true` when at least one copy was removed.
pub(crate) fn remove_line(
    dir: &Path,
    name: &str,
) -> impl FnMut() -> Result<bool, DevLoopError> + use<> {
    let dir = dir.to_path_buf();
    let name = name.to_owned();
    move || {
        let target = resolve_under(&dir, &name)?;
        let meta = std::fs::metadata(&target)
            .map_err(|e| DevLoopError::msg(format!("{}: {e}", target.display())))?;
        let mode = file_mode(&meta);
        let data = std::fs::read(&target)
            .map_err(|e| DevLoopError::msg(format!("{}: {e}", target.display())))?;
        let text = String::from_utf8(data)
            .map_err(|e| DevLoopError::msg(format!("{}: invalid UTF-8: {e}", target.display())))?;
        let kept = text.replace(TIMING_EDIT, "");
        if kept == text {
            return Ok(false);
        }
        write_atomic(&target, kept.as_bytes(), mode, 0o755)?;
        Ok(true)
    }
}

#[cfg(unix)]
fn file_mode(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn file_mode(_meta: &std::fs::Metadata) -> u32 {
    0o644
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use jiff::Timestamp;

    use super::*;
    use crate::measure::{Deps, measure};
    use crate::suites::SuiteReports;
    use crate::test_support::{FakeRepo, baseline_reviews, no_read, one_commit};

    #[test]
    fn append_line_edits_and_restores_and_a_left_line_is_removed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lib.rs");
        std::fs::write(&path, b"fn main() {}\n").expect("write");
        let was_ts: Timestamp = "2026-11-01T12:00:00Z".parse().expect("valid timestamp");
        let was = SystemTime::from(was_ts);
        File::open(&path)
            .expect("open")
            .set_modified(was)
            .expect("set_modified");

        let mut edit = append_line(dir.path(), "lib.rs");
        let restore = edit().expect("edit");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            format!("fn main() {{}}\n{TIMING_EDIT}")
        );
        restore().expect("restore");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "fn main() {}\n"
        );
        let restored_mtime = std::fs::metadata(&path)
            .expect("meta")
            .modified()
            .expect("mtime");
        assert_eq!(restored_mtime, was);

        let _ = edit().expect("second edit");
        let mut unedit = remove_line(dir.path(), "lib.rs");
        assert!(unedit().expect("remove left line"));
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "fn main() {}\n"
        );
        assert!(!unedit().expect("clean file"));

        let mut missing = append_line(dir.path(), "missing.rs");
        assert!(missing().is_err());

        let repo = FakeRepo {
            log: one_commit(),
            ..FakeRepo::default()
        };
        let mut git = repo.git_fn();
        let mut smoke = || Ok(Duration::from_secs(1));
        let mut noop_edit = || Ok(Box::new(|| Ok(())) as RestoreFn);
        let mut left_unedit = || Ok(true);
        let mut note = Vec::new();
        let suites = SuiteReports::default();
        let mut d = Deps {
            known: 0,
            lands: "",
            suites: &suites,
            tracked: None,
            git: &mut git,
            read: &no_read,
            smoke: &mut smoke,
            edit: &mut noop_edit,
            unedit: &mut left_unedit,
            log: &mut note,
        };
        let reviews = baseline_reviews(&dir);
        let _ = measure(&mut d, "HEAD", &reviews, 1).expect("measure");
        let note_str = String::from_utf8(note).expect("utf8");
        assert!(
            note_str.contains("removed the timing line a killed run left"),
            "note: {note_str}"
        );
    }

    #[test]
    fn restore_guard_restores_file_on_drop_and_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lib.rs");
        let original = "fn original() -> usize { 42 }\n";
        std::fs::write(&path, original).expect("write");
        let was_ts: Timestamp = "2026-11-01T12:00:00Z".parse().expect("valid timestamp");
        let was = SystemTime::from(was_ts);
        File::open(&path)
            .expect("open")
            .set_modified(was)
            .expect("set_modified");

        // Early return / drop path restores exact bytes and mtime.
        {
            let mut edit = append_line(dir.path(), "lib.rs");
            let restore = edit().expect("edit");
            let _guard = RestoreGuard::new(restore);
            assert!(
                std::fs::read_to_string(&path)
                    .expect("read")
                    .contains(TIMING_EDIT)
            );
        }
        assert_eq!(std::fs::read_to_string(&path).expect("read"), original);
        assert_eq!(
            std::fs::metadata(&path)
                .expect("meta")
                .modified()
                .expect("mtime"),
            was
        );

        // smoke_run error/cancel path also restores the touched file.
        let mut edit = append_line(dir.path(), "lib.rs");
        let mut calls = 0usize;
        let mut smoke = || {
            calls += 1;
            if calls == 3 {
                return Err(DevLoopError::msg("interrupted"));
            }
            Ok(Duration::from_secs(1))
        };
        let mut log = Vec::new();
        let err = smoke_run(&mut smoke, &mut edit, &mut log, 1).expect_err("smoke error");
        assert!(err.to_string().contains("interrupted"), "err={err}");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), original);
        assert_eq!(
            std::fs::metadata(&path)
                .expect("meta")
                .modified()
                .expect("mtime"),
            was
        );

        // Unwind/panic path also restores the touched file via Drop.
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut edit = append_line(dir.path(), "lib.rs");
            let restore = edit().expect("edit");
            let _guard = RestoreGuard::new(restore);
            assert!(
                std::fs::read_to_string(&path)
                    .expect("read")
                    .contains(TIMING_EDIT)
            );
            panic!("simulated abort");
        }));
        assert!(panicked.is_err());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), original);
        assert_eq!(
            std::fs::metadata(&path)
                .expect("meta")
                .modified()
                .expect("mtime"),
            was
        );
    }
}
