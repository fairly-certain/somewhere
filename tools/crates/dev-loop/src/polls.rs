//! Wall-clock poll counting in tracked Go test code.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use sw_scorecard::{Line, METRIC_POLLS_GO, go_polls, poll_test_code};

use crate::DevLoopError;
use crate::measure::{GitFn, ReadFn};

/// Counts wall-clock polls across tracked Go test files and logs the top five packages.
pub(crate) fn poll_lines(
    git: &mut GitFn<'_>,
    read: &ReadFn<'_>,
    log: &mut dyn Write,
) -> Result<Vec<Line>, DevLoopError> {
    let out = git(&[
        "ls-files",
        "-z",
        "--full-name",
        "--",
        ":(top)clients/cli/*.go",
        ":(top)runtime/*.go",
        ":(top)tools/*.go",
        ":(top)cli/*.go",
    ])?;
    let mut total = 0i64;
    let mut files = 0i64;
    let mut by_package: BTreeMap<String, usize> = BTreeMap::new();
    for name in out.split('\0') {
        if !poll_test_code(name) {
            continue;
        }
        let Some(text) = read(name)? else {
            continue;
        };
        let found = go_polls(name, &text)?;
        files += 1;
        total += found.len() as i64;
        if !found.is_empty() {
            let dir = Path::new(name)
                .parent()
                .and_then(|p| p.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(".");
            *by_package.entry(dir.to_owned()).or_insert(0) += found.len();
        }
    }
    let mut packages: Vec<(String, usize)> = by_package.into_iter().collect();
    packages.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top: Vec<String> = packages
        .into_iter()
        .take(5)
        .map(|(pkg, count)| format!("{pkg} {count}"))
        .collect();
    let _ = writeln!(
        log,
        "sw-dev-loop: {total} polls on the wall clock in {files} Go test files; the most: {}",
        top.join(", ")
    );
    Ok(vec![Line {
        metric: METRIC_POLLS_GO.to_owned(),
        value: total as f64,
        unit: "count".to_owned(),
        stat: "value".to_owned(),
        n: files.max(1),
        ..Line::default()
    }])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{FakeRepo, go_testdata};

    fn poll_fixture(name: &str) -> Result<Option<Vec<u8>>, DevLoopError> {
        let base = Path::new(name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let path = go_testdata().join("polls").join(format!("{base}.fixture"));
        match std::fs::read(&path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(DevLoopError::msg(format!("{}: {e}", path.display()))),
        }
    }

    fn marked(text: &[u8]) -> Vec<usize> {
        text.split(|&b| b == b'\n')
            .enumerate()
            .filter_map(|(i, line)| {
                let s = String::from_utf8_lossy(line);
                s.trim().ends_with("// poll").then_some(i + 1)
            })
            .collect()
    }

    #[test]
    fn go_polls_find_each_poll_and_nothing_else() {
        for name in [
            "cli/x/poll_test.go",
            "cli/internal/gates/harness.go",
            "cli/x/local_test.go",
        ] {
            let text = poll_fixture(name).expect("fixture").expect("present");
            let got = go_polls(name, &text).expect("go_polls");
            assert_eq!(got, marked(&text), "{name}");
        }
    }

    #[test]
    fn a_sleep_is_a_poll_only_outside_a_test_file() {
        let text = poll_fixture("harness.go")
            .expect("fixture")
            .expect("present");
        let got = go_polls("cli/internal/gates/harness_test.go", &text).expect("go_polls");
        assert!(got.is_empty(), "got {got:?}");
    }

    #[test]
    fn poll_test_code_is_the_go_test_files_and_the_gates() {
        for (name, want) in [
            ("cli/internal/x/a_test.go", true),
            ("cli/internal/gates/harness.go", true),
            ("cli/internal/gates/fleet_test.go", true),
            ("cli/internal/x/a.go", false),
            ("cli/internal/gates/testdata/a.go", false),
            ("cli/internal/x/testdata/a_test.go", false),
            ("guest/sw-guestd/a_test.go", false),
            ("cli/internal/testutil/wait/wait.go", false),
            ("cli/internal/gates/harness.go.orig", false),
            ("cli/internal/testutil/wait/x_test.rs", false),
        ] {
            assert_eq!(poll_test_code(name), want, "{name}");
        }
    }

    #[test]
    fn poll_lines_count_the_tracked_test_code() {
        let files = "cli/x/poll_test.go\0cli/internal/gates/harness.go\0cli/x/local_test.go\0cli/x/gone_test.go\0cli/x/poll.go\0";
        let repo = FakeRepo {
            files: files.to_owned(),
            ..FakeRepo::default()
        };
        let mut git = repo.git_fn();
        let read = |name: &str| {
            assert_ne!(name, "cli/x/poll.go", "read non-test file");
            poll_fixture(name)
        };
        let mut log = Vec::new();
        let lines = poll_lines(&mut git, &read, &mut log).expect("poll_lines");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].metric, METRIC_POLLS_GO);
        assert_eq!(lines[0].value, 6.0);
        assert_eq!(lines[0].n, 3);
        assert_eq!(lines[0].unit, "count");
        let log_str = String::from_utf8(log).expect("utf8");
        assert!(
            log_str.contains(
                "6 polls on the wall clock in 3 Go test files; the most: cli/x 5, cli/internal/gates 1"
            ),
            "log: {log_str}"
        );
    }

    #[test]
    fn poll_lines_refuse_a_file_that_does_not_parse() {
        let repo = FakeRepo {
            files: "cli/x/bad_test.go\0".to_owned(),
            ..FakeRepo::default()
        };
        let mut git = repo.git_fn();
        let read = |_: &str| Ok(Some(b"package p\nvar s = \"unterminated\n".to_vec()));
        let mut log = Vec::new();
        let err = poll_lines(&mut git, &read, &mut log).expect_err("bad go");
        assert!(!err.to_string().is_empty());
    }
}
