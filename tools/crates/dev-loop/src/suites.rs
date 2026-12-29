//! Test-suite duration extraction from nextest JUnit XML and `go test -json` reports.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use serde::Deserialize;
use sw_scorecard::{Line, RUN_DEV_LOOP, load_thresholds};

use crate::measure::TrackedFn;
use crate::{DevLoopError, fmt_f_trim};

/// Minimum duration (seconds) for an untracked suite to be emitted.
pub(crate) const SUITE_FLOOR: f64 = 5.0;
/// Metric prefix for suite durations.
pub(crate) const SUITE_PREFIX: &str = "devloop.suite.";
/// Metric suffix for suite durations.
pub(crate) const SUITE_SUFFIX: &str = ".seconds";

const GO_MODULES: &[&str] = &[
    "github.com/fairly-certain/somewhere/clients/cli/",
    "github.com/fairly-certain/somewhere/runtime/",
    "github.com/fairly-certain/somewhere/tools/",
];

/// Raw report payloads for Rust (nextest JUnit XML) and Go (`go test -json`).
#[derive(Debug, Clone, Default)]
pub(crate) struct SuiteReports {
    pub(crate) rust: Vec<Vec<u8>>,
    pub(crate) go_js: Vec<Vec<u8>>,
}

/// Reads named report files and loads the thresholds file to identify tracked suite metrics.
pub(crate) fn read_suites(
    rust_paths: &[String],
    go_paths: &[String],
    thresholds_path: &str,
) -> Result<(SuiteReports, Box<TrackedFn>), DevLoopError> {
    let mut reports = SuiteReports::default();
    for path in rust_paths {
        let data = std::fs::read(path).map_err(|e| DevLoopError::msg(format!("{path}: {e}")))?;
        reports.rust.push(data);
    }
    for path in go_paths {
        let data = std::fs::read(path).map_err(|e| DevLoopError::msg(format!("{path}: {e}")))?;
        reports.go_js.push(data);
    }
    let th = load_thresholds(Path::new(thresholds_path))?;
    let tracked_keys: std::collections::BTreeSet<String> = th
        .keys()
        .filter_map(|k| k.strip_suffix(&format!("@{RUN_DEV_LOOP}")))
        .map(str::to_owned)
        .collect();
    let tracked: Box<TrackedFn> = Box::new(move |metric: &str| tracked_keys.contains(metric));
    Ok((reports, tracked))
}

#[derive(Debug, Deserialize)]
struct GoEvent {
    #[serde(rename = "Action", default)]
    action: String,
    #[serde(rename = "Package", default)]
    package: String,
    #[serde(rename = "Test", default)]
    test: String,
    #[serde(rename = "Elapsed", default)]
    elapsed: f64,
}

/// Parses `go test -json` output into per-package elapsed seconds.
pub(crate) fn go_suites(report: &[u8]) -> Result<BTreeMap<String, f64>, DevLoopError> {
    let text = std::str::from_utf8(report)
        .map_err(|e| DevLoopError::msg(format!("the go test -json output: invalid UTF-8: {e}")))?;
    let mut out = BTreeMap::new();
    for (idx, line) in text.split('\n').enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let e: GoEvent = serde_json::from_str(trimmed).map_err(|err| {
            DevLoopError::msg(format!("the go test -json output, line {}: {err}", idx + 1))
        })?;
        if e.test.is_empty() && !e.package.is_empty() && (e.action == "pass" || e.action == "fail")
        {
            out.insert(e.package, e.elapsed);
        }
    }
    Ok(out)
}

/// Parses a nextest JUnit XML report into per-binary summed test durations in seconds.
pub(crate) fn rust_suites(report: &[u8]) -> Result<BTreeMap<String, f64>, DevLoopError> {
    let text = std::str::from_utf8(report)
        .map_err(|e| DevLoopError::msg(format!("the nextest JUnit report: invalid UTF-8: {e}")))?;
    let mut out = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut current_suite: Option<(String, f64)> = None;
    let bytes = text.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let Some(rel_lt) = text[i..].find('<') else {
            break;
        };
        i += rel_lt;
        if text[i..].starts_with("<!--") {
            let Some(end) = text[i + 4..].find("-->") else {
                return Err(DevLoopError::msg(
                    "the nextest JUnit report: unterminated comment",
                ));
            };
            i += 4 + end + 3;
            continue;
        }
        if text[i..].starts_with("<?") {
            let Some(end) = text[i + 2..].find("?>") else {
                return Err(DevLoopError::msg(
                    "the nextest JUnit report: unterminated processing instruction",
                ));
            };
            i += 2 + end + 2;
            continue;
        }
        if text[i..].starts_with("<![CDATA[") {
            let Some(end) = text[i + 9..].find("]]>") else {
                return Err(DevLoopError::msg(
                    "the nextest JUnit report: unterminated CDATA section",
                ));
            };
            i += 9 + end + 3;
            continue;
        }
        if text[i..].starts_with("</") {
            let Some(end) = text[i + 2..].find('>') else {
                return Err(DevLoopError::msg(
                    "the nextest JUnit report: unterminated closing tag",
                ));
            };
            let tag = text[i + 2..i + 2 + end].trim();
            i += 2 + end + 1;
            let Some(open) = stack.pop() else {
                return Err(DevLoopError::msg(format!(
                    "the nextest JUnit report: unexpected closing tag </{tag}>"
                )));
            };
            if open != tag {
                return Err(DevLoopError::msg(format!(
                    "the nextest JUnit report: mismatched closing tag </{tag}> for <{open}>"
                )));
            }
            if tag == "testsuite"
                && stack.len() == 1
                && let Some((name, total)) = current_suite.take()
            {
                *out.entry(name).or_insert(0.0) += total;
            }
            continue;
        }
        let open_tag = parse_open_tag(text, i)?;
        let tag = open_tag.tag;
        let attrs = open_tag.attrs;
        let self_closing = open_tag.self_closing;
        i = open_tag.next;
        let depth = stack.len();
        if depth == 1 && tag == "testsuite" {
            let name = attrs
                .iter()
                .find(|(k, _)| k == "name")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            if self_closing {
                out.entry(name).or_insert(0.0);
            } else {
                current_suite = Some((name, 0.0));
            }
        } else if depth == 2
            && tag == "testcase"
            && let Some((suite_name, total)) = current_suite.as_mut()
            && let Some((_, raw_time)) = attrs.iter().find(|(k, _)| k == "time")
            && !raw_time.is_empty()
        {
            let secs: f64 = raw_time.parse().map_err(|e| {
                DevLoopError::msg(format!(
                    "the nextest JUnit report: {suite_name}: the time {raw_time:?}: {e}"
                ))
            })?;
            *total += secs;
        }
        if !self_closing {
            stack.push(tag);
        }
    }

    if !stack.is_empty() {
        return Err(DevLoopError::msg(format!(
            "the nextest JUnit report: unclosed tag <{}>",
            stack.last().map(String::as_str).unwrap_or("")
        )));
    }
    Ok(out)
}

struct OpenTag {
    tag: String,
    attrs: Vec<(String, String)>,
    self_closing: bool,
    next: usize,
}

fn parse_open_tag(text: &str, start: usize) -> Result<OpenTag, DevLoopError> {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    let name_start = i;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }
    let tag = text[name_start..i].to_owned();
    if tag.is_empty() {
        return Err(DevLoopError::msg("the nextest JUnit report: empty tag"));
    }
    let mut attrs = Vec::new();
    let mut self_closing = false;
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(DevLoopError::msg(
                "the nextest JUnit report: unterminated tag",
            ));
        }
        if bytes[i] == b'>' {
            i += 1;
            break;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'>') {
            self_closing = true;
            i += 2;
            break;
        }
        let k_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let key = text[k_start..i].to_owned();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            return Err(DevLoopError::msg(format!(
                "the nextest JUnit report: missing '=' after attribute {key:?}"
            )));
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let Some(&quote @ (b'"' | b'\'')) = bytes.get(i) else {
            return Err(DevLoopError::msg(format!(
                "the nextest JUnit report: unquoted attribute {key:?}"
            )));
        };
        i += 1;
        let v_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(DevLoopError::msg(format!(
                "the nextest JUnit report: unterminated attribute {key:?}"
            )));
        }
        let val = unescape_xml(&text[v_start..i]);
        i += 1;
        attrs.push((key, val));
    }
    Ok(OpenTag {
        tag,
        attrs,
        self_closing,
        next: i,
    })
}

fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        let Some(semi) = rest.find(';') else {
            out.push('&');
            continue;
        };
        let entity = &rest[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                if let Some(ch) = u32::from_str_radix(&num[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(ch);
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            num if num.starts_with('#') => {
                if let Some(ch) = num[1..].parse::<u32>().ok().and_then(char::from_u32) {
                    out.push(ch);
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            other => {
                out.push('&');
                out.push_str(other);
                out.push(';');
            }
        }
        rest = &rest[semi + 1..];
    }
    out.push_str(rest);
    out
}

/// Converts a binary or package name into `<lang>.<dotted_name>`.
pub(crate) fn suite_name(lang: &str, name: &str) -> String {
    let mut trimmed = name;
    for module in GO_MODULES {
        if let Some(rest) = trimmed.strip_prefix(module) {
            trimmed = rest;
            break;
        }
    }
    let normalized = trimmed
        .replace("::", ".")
        .replace('/', ".")
        .replace([' ', '@'], "_");
    format!("{lang}.{normalized}")
}

/// Computes the best-run duration lines for all suites over [`SUITE_FLOOR`] or present in `tracked`.
pub(crate) fn suite_lines(
    reports: &SuiteReports,
    tracked: Option<&TrackedFn>,
    mut log: Option<&mut dyn Write>,
) -> Result<Vec<Line>, DevLoopError> {
    let mut best: BTreeMap<String, f64> = BTreeMap::new();
    let mut runs: BTreeMap<String, i64> = BTreeMap::new();
    let mut times: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (lang, list, is_rust) in [("rust", &reports.rust, true), ("go", &reports.go_js, false)] {
        for report in list {
            let parsed = if is_rust {
                rust_suites(report)?
            } else {
                go_suites(report)?
            };
            for (name, secs) in parsed {
                let metric = format!("{SUITE_PREFIX}{}{SUITE_SUFFIX}", suite_name(lang, &name));
                best.entry(metric.clone())
                    .and_modify(|old| {
                        if secs < *old {
                            *old = secs;
                        }
                    })
                    .or_insert(secs);
                *runs.entry(metric.clone()).or_insert(0) += 1;
                let rounded = (secs * 10.0).round() / 10.0;
                times.entry(metric).or_default().push(fmt_f_trim(rounded));
            }
        }
    }

    let mut lines = Vec::new();
    for (metric, secs) in best {
        if secs <= SUITE_FLOOR && tracked.is_none_or(|f| !f(&metric)) {
            continue;
        }
        if let Some(w) = log.as_deref_mut() {
            let joined = times.get(&metric).map(|v| v.join(", ")).unwrap_or_default();
            let _ = writeln!(w, "sw-dev-loop: {metric}: {joined} s");
        }
        let n = runs.get(&metric).copied().unwrap_or(0);
        lines.push(Line {
            metric,
            value: (secs * 10.0).round() / 10.0,
            unit: "s".to_owned(),
            stat: "best".to_owned(),
            n,
            ..Line::default()
        });
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::repo_root;

    fn junit(kernel: &str, store: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="4" failures="0" errors="0" uuid="u" timestamp="2026-11-17T05:00:00Z" time="9.000">
    <testsuite name="forge-kernel::kernel" tests="2" disabled="0" errors="0" failures="0">
        <testcase name="schedule::a" classname="forge-kernel::kernel" timestamp="2026-11-17T05:00:00Z" time="{kernel}">
            <flakyFailure message="code 101" type="test failure">once</flakyFailure>
        </testcase>
        <testcase name="schedule::b" classname="forge-kernel::kernel" timestamp="2026-11-17T05:00:00Z" time="2.000"/>
    </testsuite>
    <testsuite name="forge-store" tests="2" disabled="0" errors="0" failures="0">
        <testcase name="tests::fast" classname="forge-store" timestamp="2026-11-17T05:00:00Z" time="{store}"/>
        <testcase name="tests::skipped" classname="forge-store"/>
    </testsuite>
</testsuites>
"#
        )
        .into_bytes()
    }

    fn go_json_output(machined: &str) -> Vec<u8> {
        format!(
            concat!(
                r#"{{"Action":"start","Package":"github.com/fairly-certain/somewhere/runtime/internal/machined"}}"#, "\n",
                r#"{{"Action":"run","Package":"github.com/fairly-certain/somewhere/runtime/internal/machined","Test":"TestX"}}"#, "\n",
                r#"{{"Action":"pass","Package":"github.com/fairly-certain/somewhere/runtime/internal/machined","Test":"TestX","Elapsed":3}}"#, "\n",
                r#"{{"Action":"pass","Package":"github.com/fairly-certain/somewhere/runtime/internal/machined","Elapsed":{}}}"#, "\n",
                r#"{{"Action":"skip","Package":"github.com/fairly-certain/somewhere/clients/cli/cmd/forge","Elapsed":0}}"#, "\n",
                "# a line of go's own\n",
                r#"{{"Action":"fail","Package":"github.com/fairly-certain/somewhere/tools/internal/gates","Elapsed":4.2}}"#, "\n",
            ),
            machined
        )
        .into_bytes()
    }

    fn values(lines: &[Line]) -> BTreeMap<String, f64> {
        lines.iter().map(|l| (l.metric.clone(), l.value)).collect()
    }

    #[test]
    fn suite_lines_take_each_suites_best_over_the_floor() {
        let r = SuiteReports {
            rust: vec![junit("9.000", "1.000"), junit("4.500", "1.200")],
            go_js: vec![go_json_output("12.5"), go_json_output("30")],
        };
        let tracked = |metric: &str| metric == "devloop.suite.go.internal.gates.seconds";
        let lines = suite_lines(&r, Some(&tracked), None).expect("suite_lines");
        let got = values(&lines);
        let want: BTreeMap<String, f64> = [
            (
                "devloop.suite.rust.forge-kernel.kernel.seconds".to_owned(),
                6.5,
            ),
            (
                "devloop.suite.go.internal.machined.seconds".to_owned(),
                12.5,
            ),
            ("devloop.suite.go.internal.gates.seconds".to_owned(), 4.2),
        ]
        .into_iter()
        .collect();
        assert_eq!(got, want);
        for l in &lines {
            assert_eq!(l.unit, "s");
            assert_eq!(l.n, 2);
        }
    }

    #[test]
    fn suite_lines_need_readable_reports() {
        let empty = suite_lines(&SuiteReports::default(), None, None).expect("empty");
        assert!(empty.is_empty());

        let bad_xml = SuiteReports {
            rust: vec![
                br#"<testsuites><testsuite name="x"><testcase time="soon"/></testsuite></testsuites>"#.to_vec(),
            ],
            go_js: vec![],
        };
        let err = suite_lines(&bad_xml, None, None).expect_err("bad time");
        assert!(err.to_string().contains("\"soon\""), "err: {err}");

        let bad_go = SuiteReports {
            rust: vec![],
            go_js: vec![b"{not json\n".to_vec()],
        };
        assert!(suite_lines(&bad_go, None, None).is_err());
    }

    #[test]
    fn read_suites_reads_the_reports_and_the_tracked_suites() {
        let dir = tempfile::tempdir().expect("tempdir");
        let report = dir.path().join("junit.xml");
        let thresholds = dir.path().join("thresholds.json");
        std::fs::write(&report, junit("1", "1")).expect("write report");
        std::fs::write(
            &thresholds,
            r#"{"devloop.suite.rust.forge-store.seconds@dev-loop": {"limit":2,"unit":"s","better":"lower","noise":0.5,"reason":"r"}}"#,
        )
        .expect("write thresholds");
        let (r, tracked) = read_suites(
            &[report.to_string_lossy().into_owned()],
            &[],
            &thresholds.to_string_lossy(),
        )
        .expect("read_suites");
        assert_eq!(r.rust.len(), 1);
        assert!(r.go_js.is_empty());
        assert!(tracked("devloop.suite.rust.forge-store.seconds"));
        assert!(!tracked("devloop.suite.rust.forge-kernel.kernel.seconds"));
        let lines = suite_lines(&r, Some(tracked.as_ref()), None).expect("suite_lines");
        assert_eq!(
            values(&lines)
                .get("devloop.suite.rust.forge-store.seconds")
                .copied(),
            Some(1.0)
        );
        let missing = dir.path().join("none.xml");
        assert!(
            read_suites(
                &[missing.to_string_lossy().into_owned()],
                &[],
                &thresholds.to_string_lossy()
            )
            .is_err()
        );
    }

    #[test]
    fn suite_lines_log_every_runs_time() {
        let mut log = Vec::new();
        let r = SuiteReports {
            rust: vec![junit("9.000", "1.000"), junit("4.500", "1.200")],
            go_js: vec![],
        };
        let _ = suite_lines(&r, None, Some(&mut log)).expect("suite_lines");
        assert_eq!(
            String::from_utf8(log).expect("utf8"),
            "sw-dev-loop: devloop.suite.rust.forge-kernel.kernel.seconds: 11, 6.5 s\n"
        );
    }

    #[test]
    fn suite_runs_remove_the_old_report_and_fail_on_a_failed_suite() {
        let path = repo_root().join("tools").join("mk").join("scorecard.mk");
        let recipe = std::fs::read_to_string(&path).expect("read scorecard.mk");
        let remove = recipe.find("rm -f \"$$junit\"").expect("rm -f junit");
        let run = recipe
            .find("cargo nextest run --locked --workspace")
            .expect("cargo nextest");
        assert!(remove < run, "rm at {remove}, run at {run}");
        for failed in [
            "the Rust suites failed in run $$run:",
            "the Go suites failed in run $$run:",
        ] {
            let idx = recipe.find(failed).expect(failed);
            let branch = recipe[idx..].split('}').next().unwrap_or("");
            assert!(
                branch.contains("exit 1"),
                "branch {failed:?} does not exit 1: {branch}"
            );
        }
    }
}
