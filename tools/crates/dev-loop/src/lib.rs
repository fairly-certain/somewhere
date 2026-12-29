//! Development-loop metrics collector (`sw-dev-loop`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod cli;
mod commits;
mod lands;
mod marks;
mod measure;
mod mutants;
mod polls;
mod process;
mod smoke;
mod suites;
mod testlines;
mod testlines_go;

use std::path::{Component, Path, PathBuf};

pub use crate::cli::{run_cli, run_cli_with_cancel};

/// Error returned by `sw-dev-loop` operations.
#[derive(Debug, thiserror::Error)]
pub enum DevLoopError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// Wrapper around scorecard errors.
    #[error(transparent)]
    Scorecard(#[from] sw_scorecard::ScorecardError),
    /// Measurement or CLI usage error.
    #[error("{0}")]
    Message(String),
}

impl DevLoopError {
    pub(crate) fn msg(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}

/// Formats a floating-point number like Go's `fmt` `%g` / `strconv.FormatFloat(v, 'g', -1, 64)`.
pub(crate) fn fmt_g(v: f64) -> String {
    if v == 0.0 {
        return "0".to_owned();
    }
    if v.is_nan() {
        return "NaN".to_owned();
    }
    if v.is_infinite() {
        return if v.is_sign_positive() {
            "+Inf".to_owned()
        } else {
            "-Inf".to_owned()
        };
    }
    let abs = v.abs();
    let exp = abs.log10().floor() as i32;
    if (-4..6).contains(&exp) {
        let s = format!("{v}");
        trim_trailing_zeros(&s).to_owned()
    } else {
        let sign = if v.is_sign_negative() { "-" } else { "" };
        let sci = format!("{abs:e}");
        let (m, e) = sci.split_once('e').unwrap_or((&sci, "0"));
        let m = trim_trailing_zeros(m);
        let ev = e.parse::<i32>().unwrap_or(0);
        format!("{sign}{m}e{ev:+03}")
    }
}

/// Formats a floating-point number like Go's `fmt` `%+g`.
pub(crate) fn fmt_g_signed(v: f64) -> String {
    let s = fmt_g(v);
    if v >= 0.0 && !v.is_nan() && !s.starts_with('+') {
        format!("+{s}")
    } else {
        s
    }
}

/// Formats a floating-point number like Go's `strconv.FormatFloat(v, 'f', -1, 64)`
/// for values already rounded to tenths.
pub(crate) fn fmt_f_trim(v: f64) -> String {
    if v == 0.0 {
        return "0".to_owned();
    }
    let s = format!("{v:.1}");
    trim_trailing_zeros(&s).to_owned()
}

fn trim_trailing_zeros(s: &str) -> &str {
    if !s.contains('.') {
        return s;
    }
    let s = s.trim_end_matches('0');
    s.strip_suffix('.').unwrap_or(s)
}

/// Returns the physical line count of `text`: newlines plus one if a non-empty file lacks a
/// trailing newline.
pub(crate) fn line_count(text: &[u8]) -> usize {
    let mut n = text.iter().filter(|&&b| b == b'\n').count();
    if let Some(&last) = text.last()
        && last != b'\n'
    {
        n += 1;
    }
    n
}

/// Resolves a relative repository path strictly inside `dir`, refusing traversal or symlink
/// escape outside `dir`.
pub(crate) fn resolve_under(dir: &Path, name: &str) -> Result<PathBuf, DevLoopError> {
    let rel = Path::new(name);
    if rel.as_os_str().is_empty() || rel.is_absolute() {
        return Err(DevLoopError::msg(format!(
            "path {name:?} must be relative to {}",
            dir.display()
        )));
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir => {}
            _ => {
                return Err(DevLoopError::msg(format!(
                    "path {name:?} escapes {}",
                    dir.display()
                )));
            }
        }
    }
    let canon_dir = std::fs::canonicalize(dir)
        .map_err(|e| DevLoopError::msg(format!("{}: {e}", dir.display())))?;
    let joined = canon_dir.join(rel);
    let canon_target = std::fs::canonicalize(&joined)
        .map_err(|e| DevLoopError::msg(format!("{}: {e}", joined.display())))?;
    if !canon_target.starts_with(&canon_dir) {
        return Err(DevLoopError::msg(format!(
            "path {name:?} escapes {}",
            dir.display()
        )));
    }
    Ok(canon_target)
}

/// Reads a single file path from the repository root, mapping `NotFound` to `Ok(None)`.
pub(crate) fn read_repo_file(root: &Path, name: &str) -> Result<Option<Vec<u8>>, DevLoopError> {
    let mut full = root.to_path_buf();
    for seg in name.split('/') {
        if !seg.is_empty() {
            full.push(seg);
        }
    }
    match std::fs::read(&full) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(DevLoopError::msg(format!("{}: {e}", full.display()))),
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;
    use std::time::Duration;

    use jiff::Timestamp;

    use crate::DevLoopError;
    use crate::measure::{GitFn, RestoreFn};

    pub(crate) const MEASURED: &str = "b0e17b6c597d4383a8fdf08933d77d620af68e49";

    /// Fixed commit timestamp used across tests: 2026-11-16T23:00:00Z.
    pub(crate) fn end_time() -> Timestamp {
        "2026-11-16T23:00:00Z".parse().expect("valid timestamp")
    }

    pub(crate) fn commit_line(at: Timestamp, subject: &str) -> String {
        format!("{} {subject}\n", at.as_second())
    }

    pub(crate) fn one_commit() -> String {
        commit_line(end_time(), "fix: a")
    }

    pub(crate) fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
    }

    pub(crate) fn go_testdata() -> PathBuf {
        repo_root()
            .join("tools")
            .join("cmd")
            .join("sw-dev-loop")
            .join("testdata")
    }

    pub(crate) fn write_reviews(dir: &tempfile::TempDir, text: &str) -> String {
        let path = dir.path().join("reviews.json");
        std::fs::write(&path, text).expect("write reviews");
        path.to_string_lossy().into_owned()
    }

    pub(crate) fn baseline_reviews(dir: &tempfile::TempDir) -> String {
        write_reviews(
            dir,
            r#"[{"date": "2026-11-16", "method": "m", "window_days": 30, "fix_commits": 441, "catchable": 95, "classes": {"a": 95}}]"#,
        )
    }

    #[derive(Default)]
    pub(crate) struct FakeRepo {
        pub(crate) log: String,
        pub(crate) status: String,
        pub(crate) shallow: bool,
        pub(crate) head: String,
        pub(crate) files: String,
    }

    impl FakeRepo {
        pub(crate) fn git_fn(&self) -> impl FnMut(&[&str]) -> Result<String, DevLoopError> + '_ {
            |args: &[&str]| self.git(args)
        }

        pub(crate) fn git(&self, args: &[&str]) -> Result<String, DevLoopError> {
            match args {
                ["rev-parse", "--short", ..] => Ok(format!("{}\n", &MEASURED[..8])),
                ["rev-parse", "--is-shallow-repository"] => Ok(format!("{}\n", self.shallow)),
                ["rev-parse", "HEAD"] if !self.head.is_empty() => Ok(format!("{}\n", self.head)),
                ["rev-parse", ..] => Ok(format!("{MEASURED}\n")),
                ["log", "-1", ..] => Ok(format!("{}\n", end_time().as_second())),
                ["log", ..] => Ok(self.log.clone()),
                ["status", ..] => Ok(self.status.clone()),
                ["ls-files", ..] => Ok(self.files.clone()),
                _ => Err(DevLoopError::msg(format!(
                    "unexpected git {}",
                    args.join(" ")
                ))),
            }
        }
    }

    pub(crate) fn no_smoke() -> impl FnMut() -> Result<Duration, DevLoopError> {
        || Ok(Duration::ZERO)
    }

    pub(crate) fn no_edit_fn() -> impl FnMut() -> Result<RestoreFn, DevLoopError> {
        || Ok(Box::new(|| Ok(())))
    }

    pub(crate) fn no_unedit() -> impl FnMut() -> Result<bool, DevLoopError> {
        || Ok(false)
    }

    pub(crate) fn no_read(_name: &str) -> Result<Option<Vec<u8>>, DevLoopError> {
        Ok(None)
    }

    #[allow(dead_code)]
    pub(crate) fn _assert_git_fn(_f: &mut GitFn<'_>) {}
}
