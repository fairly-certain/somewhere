//! Static-debt ratchet checks against `thresholds.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::ScorecardError;
use crate::git::{git_exact, git_paths};
use crate::known::{
    FINDINGS_DIR, METRIC_KNOWN_FAILURES, count_known_failures, findings_for, known_failures_beside,
    load_known_failures,
};
use crate::marks::{count_marks, is_mark_file};
use crate::polls::{METRIC_POLLS_GO, go_polls, poll_test_code};
use crate::record::{Better, RUN_DEV_LOOP};
use crate::thresholds::{Threshold, Thresholds, load_thresholds};

/// Environment variable that skips the working-tree static-debt ratchet preflight.
pub const SKIP_RATCHET_ENV: &str = "SOMEWHERE_SKIP_RATCHET";

/// Legacy Go environment variable name matching `tools/internal/landqueue/ratchet.go`.
pub const LAND_SKIP_RATCHET_ENV: &str = "SOMEWHERE_LAND_SKIP_RATCHET";

const THRESHOLDS_REL_PATH: &str = "cli/testdata/scorecard/thresholds.json";
const TOOLS_THRESHOLDS_REL_PATH: &str = "tools/testdata/scorecard/thresholds.json";
const KNOWN_FAILURES_REL_PATH: &str = "cli/testdata/scorecard/known-failures.json";
const TOOLS_KNOWN_FAILURES_REL_PATH: &str = "tools/testdata/scorecard/known-failures.json";

/// Returns whether the ratchet check is disabled by environment variable.
pub fn skip_ratchet() -> bool {
    std::env::var_os(LAND_SKIP_RATCHET_ENV).is_some_and(|v| v == "1")
        || std::env::var_os(SKIP_RATCHET_ENV).is_some_and(|v| v == "1")
}

fn resolve_thresholds_rel_path(dir: &Path) -> &'static str {
    if dir.join(TOOLS_THRESHOLDS_REL_PATH).exists() {
        TOOLS_THRESHOLDS_REL_PATH
    } else {
        THRESHOLDS_REL_PATH
    }
}

fn is_thresholds_path(p: &str) -> bool {
    p == TOOLS_THRESHOLDS_REL_PATH || p == THRESHOLDS_REL_PATH
}

fn is_known_failures_path(p: &str) -> bool {
    p == TOOLS_KNOWN_FAILURES_REL_PATH || p == KNOWN_FAILURES_REL_PATH
}

fn is_ratchet_relevant(p: &str) -> bool {
    is_mark_file(p)
        || is_known_failures_path(p)
        || is_thresholds_path(p)
        || p.starts_with(&format!("{FINDINGS_DIR}/"))
}

/// One metric that a branch strictly regressed above both its `main` count and its limit.
#[derive(Debug, Clone, PartialEq)]
pub struct RatchetViolation {
    /// Metric key without `@dev-loop`.
    pub metric: String,
    /// Baseline count on `main`.
    pub main: i64,
    /// Count on the branch.
    pub branch: i64,
    /// Configured threshold limit.
    pub limit: f64,
}

/// Error reporting one or more static-debt ratchet regressions.
#[derive(Debug, Clone, PartialEq)]
pub struct RatchetError {
    /// Sorted metric violations.
    pub violations: Vec<RatchetViolation>,
    /// Thresholds file path relative to repo root.
    pub thresholds_path: String,
}

impl fmt::Display for RatchetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let th_rel = if self.thresholds_path.is_empty() {
            THRESHOLDS_REL_PATH
        } else {
            &self.thresholds_path
        };
        write!(
            f,
            "static debt ratchet refused: branch regressed {} metric(s) above {th_rel}:",
            self.violations.len()
        )?;
        for v in &self.violations {
            write!(
                f,
                "\n  {}: branch {} > limit {} (main {}, +{})",
                v.metric,
                v.branch,
                fmt_g(v.limit),
                v.main,
                v.branch - v.main
            )?;
        }
        write!(
            f,
            "\nremove the added debt/exempt/bound/poll/known-failure sites (or ask the orchestrator to adjust {th_rel} with a reason)"
        )
    }
}

impl std::error::Error for RatchetError {}

fn fmt_g(val: f64) -> String {
    if val.fract() == 0.0 {
        format!("{val:.0}")
    } else {
        format!("{val}")
    }
}

/// One file entry from `git diff --raw --no-renames --no-abbrev -z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntry {
    /// Repo-relative path.
    pub path: String,
    /// Blob SHA on the base commit.
    pub old_sha: String,
    /// True when the base entry is a regular file.
    pub old_regular: bool,
    /// True when the new entry is a regular file.
    pub new_regular: bool,
}

fn is_regular_mode(mode: &str) -> bool {
    mode == "100644" || mode == "100755"
}

/// Parses `git diff --raw --no-renames --no-abbrev -z` output.
pub fn parse_git_diff_raw(out: &str) -> Result<Vec<DiffEntry>, ScorecardError> {
    if out.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<&str> = out.split('\0').collect();
    let mut entries = Vec::new();
    let mut i = 0;
    while i + 1 < parts.len() {
        if parts[i].is_empty() {
            break;
        }
        let fields: Vec<&str> = parts[i]
            .trim_start_matches(':')
            .split_whitespace()
            .collect();
        if fields.len() < 5 {
            return Err(ScorecardError::Message(format!(
                "unexpected git diff --raw record {:?}",
                parts[i]
            )));
        }
        entries.push(DiffEntry {
            path: parts[i + 1].to_owned(),
            old_sha: fields[2].to_owned(),
            old_regular: is_regular_mode(fields[0]),
            new_regular: is_regular_mode(fields[1]),
        });
        i += 2;
    }
    Ok(entries)
}

fn git_diff_raw(dir: &Path, base: &str, head: &str) -> Result<Vec<DiffEntry>, ScorecardError> {
    if !head.is_empty() && base == head {
        return Ok(Vec::new());
    }
    let mut args = vec!["diff", "--raw", "--no-renames", "--no-abbrev", "-z", base];
    if !head.is_empty() {
        args.push(head);
    }
    let out = git_exact(dir, &[], &args)?;
    parse_git_diff_raw(&out)
}

fn is_regular_file(root: &Path, rel: &str) -> Result<bool, ScorecardError> {
    match std::fs::symlink_metadata(root.join(rel)) {
        Ok(meta) => Ok(meta.file_type().is_file()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ScorecardError::Message(format!("stat {rel}: {e}"))),
    }
}

fn git_diff_working_tree(dir: &Path, base: &str) -> Result<Vec<DiffEntry>, ScorecardError> {
    let (diff_res, ls_res) = std::thread::scope(|s| {
        let d = s.spawn(|| git_diff_raw(dir, base, ""));
        let l = s.spawn(|| {
            git_paths(
                dir,
                &[
                    "ls-files",
                    "--others",
                    "--exclude-standard",
                    "-z",
                    "--full-name",
                ],
            )
        });
        (d.join(), l.join())
    });
    let mut entries = diff_res
        .unwrap_or_else(|_| Err(ScorecardError::Message("diff worker panicked".to_owned())))?;
    let untracked = ls_res.unwrap_or_else(|_| {
        Err(ScorecardError::Message(
            "ls-files worker panicked".to_owned(),
        ))
    })?;

    let mut seen = BTreeSet::new();
    for entry in &mut entries {
        seen.insert(entry.path.clone());
        if entry.new_regular && !is_regular_file(dir, &entry.path)? {
            entry.new_regular = false;
        }
    }
    for p in untracked {
        if seen.contains(&p) || !is_regular_file(dir, &p)? {
            continue;
        }
        seen.insert(p.clone());
        entries.push(DiffEntry {
            path: p,
            old_sha: String::new(),
            old_regular: false,
            new_regular: true,
        });
    }
    Ok(entries)
}

fn lower_dev_loop_threshold<'a>(th: &'a Thresholds, metric: &str) -> Option<&'a Threshold> {
    let key = format!("{metric}@{RUN_DEV_LOOP}");
    let t = th.get(&key)?;
    (t.better == Better::Lower).then_some(t)
}

/// Checks working-tree static-debt marks, polls, and known failures against `thresholds.json`.
pub fn check_working_tree_ratchet(
    root: &Path,
    merge_base: &str,
    out: &mut dyn Write,
) -> Result<(), ScorecardError> {
    if skip_ratchet() {
        return Ok(());
    }
    match check_ratchet(root, merge_base, "", true, out, None) {
        Ok(()) => Ok(()),
        Err(RatchetOrOther::Ratchet(e)) => Err(ScorecardError::Message(e.to_string())),
        Err(RatchetOrOther::Other(e)) => Err(e),
    }
}

/// Checks that the rebased branch in `dir` (`base..head`) does not strictly increase any
/// lower-is-better static-debt, exemption, bound, poll, or known-failure count above its limit.
pub fn check_static_debt_ratchet(
    dir: &Path,
    base: &str,
    head: &str,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), ScorecardError> {
    match check_ratchet(dir, base, head, false, out, cancel) {
        Ok(()) => Ok(()),
        Err(RatchetOrOther::Ratchet(e)) => Err(ScorecardError::Message(e.to_string())),
        Err(RatchetOrOther::Other(e)) => Err(e),
    }
}

/// Outcome distinguishing structured ratchet breaches from other errors.
#[derive(Debug)]
pub enum RatchetOrOther {
    /// Static-debt ratchet threshold regression.
    Ratchet(RatchetError),
    /// Git, I/O, parse, or cancellation failure.
    Other(ScorecardError),
}

impl From<ScorecardError> for RatchetOrOther {
    fn from(err: ScorecardError) -> Self {
        Self::Other(err)
    }
}

/// Runs the static-debt ratchet against either a commit range or the working tree.
pub fn check_ratchet(
    dir: &Path,
    base: &str,
    head: &str,
    working_tree: bool,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), RatchetOrOther> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(ScorecardError::Message("interrupted".to_owned()).into());
    }
    let entries = if working_tree {
        git_diff_working_tree(dir, base)?
    } else {
        git_diff_raw(dir, base, head)?
    };
    let mut mark_entries = Vec::new();
    let mut known_relevant = false;
    let mut relevant_count = 0usize;
    let findings_prefix = format!("{FINDINGS_DIR}/");
    for e in entries {
        if !is_ratchet_relevant(&e.path) {
            continue;
        }
        relevant_count += 1;
        if is_known_failures_path(&e.path) || e.path.starts_with(&findings_prefix) {
            known_relevant = true;
        }
        if is_mark_file(&e.path) {
            mark_entries.push(e);
        }
    }
    if relevant_count == 0 {
        return Ok(());
    }

    let th_rel = resolve_thresholds_rel_path(dir);
    let th_path = dir.join(th_rel);
    let th = match load_thresholds(&th_path) {
        Ok(t) => t,
        Err(ScorecardError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(());
        }
        Err(e) => {
            return Err(ScorecardError::Message(format!("load {th_rel}: {e}")).into());
        }
    };

    let mut deltas: BTreeMap<String, i64> = BTreeMap::new();
    for e in &mark_entries {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ScorecardError::Message("interrupted".to_owned()).into());
        }
        accumulate_file_delta(dir, e, &mut deltas)?;
    }

    let mut violations = Vec::new();
    if known_relevant && let Some(v) = check_known_failures_ratchet(dir, base, &th_path, &th)? {
        violations.push(v);
    }

    let mut need_marks = false;
    let mut need_polls = false;
    let mut increased_metrics = Vec::new();
    for (metric, delta) in &deltas {
        if *delta <= 0 {
            continue;
        }
        if lower_dev_loop_threshold(&th, metric).is_none() {
            continue;
        }
        increased_metrics.push(metric.clone());
        if metric == METRIC_POLLS_GO {
            need_polls = true;
        } else {
            need_marks = true;
        }
    }

    if need_marks || need_polls {
        let mut branch_counts: BTreeMap<String, usize> = BTreeMap::new();
        if need_marks {
            count_all_marks(dir, working_tree, &mut branch_counts, cancel)?;
        }
        if need_polls {
            let polls = count_all_polls(dir, working_tree, cancel)?;
            branch_counts.insert(METRIC_POLLS_GO.to_owned(), polls);
        }
        for metric in increased_metrics {
            let Some(t) = lower_dev_loop_threshold(&th, &metric) else {
                continue;
            };
            let branch_val = i64::try_from(*branch_counts.get(&metric).unwrap_or(&0)).unwrap_or(0);
            let main_val = branch_val - deltas.get(&metric).copied().unwrap_or(0);
            if (branch_val as f64) > t.limit && branch_val > main_val {
                violations.push(RatchetViolation {
                    metric,
                    main: main_val,
                    branch: branch_val,
                    limit: t.limit,
                });
            }
        }
    }

    if !violations.is_empty() {
        violations.sort_by(|a, b| a.metric.cmp(&b.metric));
        return Err(RatchetOrOther::Ratchet(RatchetError {
            violations,
            thresholds_path: th_rel.to_owned(),
        }));
    }

    if working_tree {
        let _ = writeln!(
            out,
            "ratchet: ok ({relevant_count} relevant file(s) checked)"
        );
    } else {
        let _ = writeln!(
            out,
            "land: ratchet: ok ({relevant_count} relevant file(s) checked)"
        );
    }
    Ok(())
}

fn accumulate_file_delta(
    dir: &Path,
    e: &DiffEntry,
    deltas: &mut BTreeMap<String, i64>,
) -> Result<(), RatchetOrOther> {
    let mut head_counts = BTreeMap::new();
    if e.new_regular {
        let full = dir.join(&e.path);
        let text = std::fs::read(&full)
            .map_err(|err| ScorecardError::Message(format!("read {}: {err}", e.path)))?;
        count_file_metrics(&e.path, &text, &mut head_counts)?;
    }
    let mut base_counts = BTreeMap::new();
    if e.old_regular {
        let base_text = git_exact(dir, &[], &["cat-file", "blob", &e.old_sha]).map_err(|err| {
            ScorecardError::Message(format!("read base blob {} ({}): {err}", e.path, e.old_sha))
        })?;
        count_file_metrics(&e.path, base_text.as_bytes(), &mut base_counts)?;
    }
    for (metric, n) in head_counts {
        *deltas.entry(metric).or_default() += i64::try_from(n).unwrap_or(0);
    }
    for (metric, n) in base_counts {
        *deltas.entry(metric).or_default() -= i64::try_from(n).unwrap_or(0);
    }
    Ok(())
}

fn count_file_metrics(
    name: &str,
    text: &[u8],
    counts: &mut BTreeMap<String, usize>,
) -> Result<(), ScorecardError> {
    count_marks(name, text, counts)?;
    if poll_test_code(name) {
        let polls = go_polls(name, text)?;
        if !polls.is_empty() {
            *counts.entry(METRIC_POLLS_GO.to_owned()).or_default() += polls.len();
        }
    }
    Ok(())
}

fn check_known_failures_ratchet(
    dir: &Path,
    base: &str,
    th_path: &Path,
    th: &Thresholds,
) -> Result<Option<RatchetViolation>, RatchetOrOther> {
    let known_path = known_failures_beside(th_path);
    let head_known = load_known_failures(&known_path, &findings_for(&known_path))?;
    head_known.validate(th)?;

    let mut base_count = 0usize;
    for rel in [TOOLS_KNOWN_FAILURES_REL_PATH, KNOWN_FAILURES_REL_PATH] {
        let spec = format!("{base}:{rel}");
        if let Ok(raw) = git_exact(dir, &[], &["cat-file", "blob", &spec]) {
            base_count = count_known_failures(raw.as_bytes())
                .map_err(|e| ScorecardError::Message(format!("parse base {rel}: {e}")))?;
            break;
        }
    }
    let Some(t) = lower_dev_loop_threshold(th, METRIC_KNOWN_FAILURES) else {
        return Ok(None);
    };
    let branch_count = head_known.0.len();
    if (branch_count as f64) > t.limit && branch_count > base_count {
        return Ok(Some(RatchetViolation {
            metric: METRIC_KNOWN_FAILURES.to_owned(),
            main: i64::try_from(base_count).unwrap_or(0),
            branch: i64::try_from(branch_count).unwrap_or(0),
            limit: t.limit,
        }));
    }
    Ok(None)
}

fn ls_files(
    dir: &Path,
    include_untracked: bool,
    pathspecs: &[&str],
) -> Result<Vec<String>, ScorecardError> {
    let mut args = vec!["ls-files", "-z", "--full-name"];
    if include_untracked {
        args.extend(["--cached", "--others", "--exclude-standard"]);
    }
    args.push("--");
    args.extend(pathspecs);
    let names = git_paths(dir, &args)?;
    if !include_untracked {
        return Ok(names);
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        if seen.insert(n.clone()) {
            out.push(n);
        }
    }
    Ok(out)
}

fn count_all_marks(
    dir: &Path,
    include_untracked: bool,
    counts: &mut BTreeMap<String, usize>,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), RatchetOrOther> {
    let names = ls_files(
        dir,
        include_untracked,
        &[":(top)*.rs", ":(top)*.go", ":(top)*.swift"],
    )?;
    for name in names {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ScorecardError::Message("interrupted".to_owned()).into());
        }
        if !is_regular_file(dir, &name)? {
            continue;
        }
        let text = std::fs::read(dir.join(&name))
            .map_err(|e| ScorecardError::Message(format!("read {name}: {e}")))?;
        count_marks(&name, &text, counts)?;
    }
    Ok(())
}

fn count_all_polls(
    dir: &Path,
    include_untracked: bool,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<usize, RatchetOrOther> {
    let names = ls_files(
        dir,
        include_untracked,
        &[
            ":(top)cli/*.go",
            ":(top)clients/*.go",
            ":(top)runtime/*.go",
            ":(top)tools/*.go",
        ],
    )?;
    let mut total = 0usize;
    for name in names {
        if !poll_test_code(&name) {
            continue;
        }
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ScorecardError::Message("interrupted".to_owned()).into());
        }
        if !is_regular_file(dir, &name)? {
            continue;
        }
        let text = std::fs::read(dir.join(&name))
            .map_err(|e| ScorecardError::Message(format!("read {name}: {e}")))?;
        total += go_polls(&name, &text)?.len();
    }
    Ok(total)
}
