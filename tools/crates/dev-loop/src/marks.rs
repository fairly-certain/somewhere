//! Static lint mark counting across tracked Rust, Go, and Swift files.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use sw_scorecard::{Line, count_marks, mark_kinds};

use crate::DevLoopError;
use crate::measure::{GitFn, ReadFn};

/// Counts marks in tracked `.rs`, `.go`, and `.swift` files of the working tree, emitting one
/// line per class for debt, exemption, and bound prefixes even when the count is zero.
pub(crate) fn mark_lines(
    git: &mut GitFn<'_>,
    read: &ReadFn<'_>,
    log: &mut dyn Write,
) -> Result<Vec<Line>, DevLoopError> {
    let out = git(&[
        "ls-files",
        "-z",
        "--full-name",
        "--",
        ":(top)*.rs",
        ":(top)*.go",
        ":(top)*.swift",
    ])?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut files: BTreeMap<String, i64> = BTreeMap::new();
    for name in out.split('\0') {
        if name.is_empty() {
            continue;
        }
        let Some(text) = read(name)? else {
            continue;
        };
        let ext = Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        *files.entry(ext).or_insert(0) += 1;
        count_marks(name, &text, &mut counts)?;
    }

    let mut lines = Vec::new();
    for selector in [
        |k: &sw_scorecard::MarkKind| k.prefix,
        |k: &sw_scorecard::MarkKind| k.exempt,
        |k: &sw_scorecard::MarkKind| k.bound,
    ] {
        for kind in mark_kinds() {
            let prefix = selector(kind);
            if prefix.is_empty() {
                continue;
            }
            for class in kind.classes {
                let metric = format!("{prefix}{class}");
                let n: i64 = kind
                    .suffixes
                    .iter()
                    .map(|s| files.get(*s).copied().unwrap_or(0))
                    .sum();
                let value = counts.get(&metric).copied().unwrap_or(0) as f64;
                lines.push(Line {
                    metric,
                    value,
                    unit: "count".to_owned(),
                    stat: "value".to_owned(),
                    n: n.max(1),
                    ..Line::default()
                });
            }
        }
    }
    let _ = writeln!(
        log,
        "sw-dev-loop: counted the marks in {} Rust, {} Go and {} Swift files",
        files.get(".rs").copied().unwrap_or(0),
        files.get(".go").copied().unwrap_or(0),
        files.get(".swift").copied().unwrap_or(0),
    );
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use sw_scorecard::{bound_metrics, exempt_metrics, mark_metrics};

    use super::*;
    use crate::measure::{Deps, measure};
    use crate::suites::SuiteReports;
    use crate::test_support::{
        FakeRepo, MEASURED, baseline_reviews, go_testdata, no_edit_fn, no_smoke, no_unedit,
        one_commit,
    };

    fn fixture_read(name: &str) -> Result<Option<Vec<u8>>, DevLoopError> {
        let base = Path::new(name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let path = go_testdata().join("marks").join(format!("{base}.fixture"));
        match std::fs::read(&path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(DevLoopError::msg(format!("{}: {e}", path.display()))),
        }
    }

    #[test]
    fn mark_counts_count_each_class_of_each_form() {
        let repo = FakeRepo {
            files: "core/lib.rs\0cli/run.go\0core/gone.rs\0docs/x.md\0app/Store.swift\0".to_owned(),
            ..FakeRepo::default()
        };
        let mut git = repo.git_fn();
        let mut log = Vec::new();
        let lines = mark_lines(&mut git, &fixture_read, &mut log).expect("mark_lines");
        let want: BTreeMap<&str, f64> = [
            ("devloop.marked.rust.time", 2.0),
            ("devloop.marked.rust.spawn", 1.0),
            ("devloop.marked.rust.index", 1.0),
            ("devloop.marked.rust_test.time", 1.0),
            ("devloop.marked.go.time", 1.0),
            ("devloop.marked.go.files", 1.0),
            ("devloop.marked.names", 2.0),
            ("devloop.exempt.rust.files", 1.0),
            ("devloop.exempt.rust.index", 1.0),
            ("devloop.exempt.rust_test.time", 1.0),
            ("devloop.exempt.go.process", 1.0),
            ("devloop.exempt.names", 2.0),
            ("devloop.marked.invariant", 1.0),
            ("devloop.exempt.invariant", 2.0),
            ("devloop.marked.flag", 1.0),
            ("devloop.exempt.flag", 1.0),
            ("devloop.exempt.digest", 1.0),
            ("devloop.marked.durable", 1.0),
            ("devloop.marked.rust_test.timeout", 1.0),
            ("devloop.exempt.rust_test.timeout", 1.0),
            ("devloop.bound.rust_test.timeout", 2.0),
        ]
        .into_iter()
        .collect();
        let mut got = Vec::new();
        for l in &lines {
            got.push(l.metric.clone());
            let want_n = if l.metric.ends_with(".names") { 3 } else { 1 };
            let want_v = want.get(l.metric.as_str()).copied().unwrap_or(0.0);
            assert_eq!(l.value, want_v, "{} value", l.metric);
            assert_eq!(l.unit, "count", "{} unit", l.metric);
            assert_eq!(l.n, want_n, "{} n", l.metric);
        }
        let mut all = mark_metrics();
        all.extend(exempt_metrics());
        all.extend(bound_metrics());
        assert_eq!(got, all);
        assert_eq!(all.len(), 37);
    }

    #[test]
    fn a_mark_of_an_unknown_class_is_an_error() {
        let repo = FakeRepo {
            files: "core/unknown.rs\0".to_owned(),
            ..FakeRepo::default()
        };
        let mut git = repo.git_fn();
        let mut log = Vec::new();
        let err = mark_lines(&mut git, &fixture_read, &mut log).expect_err("unknown class");
        assert!(
            err.to_string()
                .contains("core/unknown.rs:3: the mark names the class \"sleep\""),
            "err: {err}"
        );
    }

    #[test]
    fn a_bound_outside_a_timeout_rule_and_a_timeout_mark_of_another_class_are_errors() {
        for (name, want) in [
            (
                "core/bound.rs",
                "core/bound.rs:4: the mark is bound(time), and only a timeout rule's mark may be a bound",
            ),
            (
                "core/timeclass.rs",
                "core/timeclass.rs:4: the mark names the class \"time\", which is not one of timeout",
            ),
        ] {
            let repo = FakeRepo {
                files: format!("{name}\0"),
                ..FakeRepo::default()
            };
            let mut git = repo.git_fn();
            let mut log = Vec::new();
            let err = mark_lines(&mut git, &fixture_read, &mut log).expect_err(name);
            assert!(
                err.to_string().contains(want),
                "{name}: err = {err}, want {want:?}"
            );
        }
    }

    #[test]
    fn measure_writes_the_mark_counts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reviews = baseline_reviews(&dir);
        let repo = FakeRepo {
            log: one_commit(),
            files: "core/lib.rs\0".to_owned(),
            ..FakeRepo::default()
        };
        let mut git = repo.git_fn();
        let mut smoke = no_smoke();
        let mut edit = no_edit_fn();
        let mut unedit = no_unedit();
        let mut log = Vec::new();
        let suites = SuiteReports::default();
        let mut d = Deps {
            known: 0,
            lands: "",
            suites: &suites,
            tracked: None,
            git: &mut git,
            read: &fixture_read,
            smoke: &mut smoke,
            edit: &mut edit,
            unedit: &mut unedit,
            log: &mut log,
        };
        let lines = measure(&mut d, "HEAD", &reviews, 0).expect("measure");
        let l = lines
            .iter()
            .find(|l| l.metric == "devloop.marked.rust.time")
            .expect("rust time line");
        assert_eq!(l.value, 2.0);
        assert_eq!(l.run, sw_scorecard::RUN_DEV_LOOP);
        assert_eq!(l.commit, &MEASURED[..8]);
    }

    #[test]
    fn text_where_no_linter_honours_a_mark_is_not_counted() {
        let cases = [
            (
                "a Go example in a comment",
                "x.go",
                "package p\n// //nolint:forbidigo // debt\x28time): x\n",
            ),
            (
                "a Go block comment",
                "x.go",
                "package p\n/* //nolint:forbidigo // debt\x28time): x */\n",
            ),
            (
                "a Go string",
                "x.go",
                "package p\nvar s = \"//nolint:forbidigo // debt\x28time): x\"\n",
            ),
            (
                "a Go raw string",
                "x.go",
                "package p\nvar s = `//nolint:forbidigo // debt\x28time): x`\n",
            ),
            (
                "a Rust doc comment",
                "x.rs",
                "/// #[expect(clippy::x, reason = \"debt\x28time): x\")]\nfn f() {}\n",
            ),
            (
                "a Rust inner doc comment",
                "x.rs",
                "//! reason = \"debt\x28time): x\"\n",
            ),
            (
                "a Rust block comment",
                "x.rs",
                "/* #[expect(clippy::x, reason = \"debt\x28time): x\")] */\n",
            ),
            (
                "a Rust string",
                "x.rs",
                "const S: &str = \"#[expect(clippy::x, reason = \\\"debt\x28time): x\\\")]\";\n",
            ),
            (
                "a Rust raw string",
                "x.rs",
                "const S: &str = r#\"#[expect(clippy::x, reason = \"debt\x28time): x\")]\"#;\n",
            ),
            (
                "a Rust allow",
                "x.rs",
                "#[allow(clippy::x, reason = \"debt\x28time): x\")]\nfn f() {}\n",
            ),
            (
                "a doc-comment suppression",
                "x.rs",
                "/// ast-grep-ignore: r -- debt\x28time): x\nfn f() {}\n",
            ),
            (
                "a suppression in a string",
                "x.rs",
                "const S: &str = \"// ast-grep-ignore: r -- debt\x28time): x\";\n",
            ),
            (
                "a block-comment suppression",
                "x.rs",
                "/* ast-grep-ignore: r -- debt\x28time): x */\n",
            ),
            (
                "a Go suppression in a string",
                "x.go",
                "package p\nvar s = \"// ast-grep-ignore: no-capability-literal-go -- debt\x28names): x\"\n",
            ),
            (
                "a Go block-comment suppression",
                "x.go",
                "package p\n/* ast-grep-ignore: no-capability-literal-go -- debt\x28names): x */\n",
            ),
            (
                "a Go suppression of another rule",
                "x.go",
                "package p\n// ast-grep-ignore: r -- debt\x28time): x\n",
            ),
            (
                "a Swift doc comment",
                "x.swift",
                "/// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\n",
            ),
            (
                "a Swift nested block comment",
                "x.swift",
                "/* /* */ // ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x */\n",
            ),
            (
                "a Swift string",
                "x.swift",
                "let s = \"// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\"\n",
            ),
            (
                "a Swift raw string",
                "x.swift",
                "let s = #\"\"// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\"#\n",
            ),
            (
                "a Swift multi-line string",
                "x.swift",
                "let s = \"\"\"\n// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\n\"\"\"\n",
            ),
            (
                "a Swift interpolation's string",
                "x.swift",
                "let s = \"\\(f(\")\"))// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\"\n",
            ),
        ];
        for (name, file, text) in cases {
            let mut counts = BTreeMap::new();
            count_marks(file, text.as_bytes(), &mut counts).expect(name);
            assert!(counts.is_empty(), "{name}: counted {counts:?}");
        }
        for (file, text) in [
            (
                "x.go",
                "package p\nfunc f() {\n\tg() //nolint:forbidigo // debt\x28time): x\n}\n",
            ),
            (
                "y.rs",
                "#[expect(clippy::x, reason = \"debt\x28time): x\")]\nfn f() {}\n",
            ),
            (
                "z.rs",
                "fn f() {\n    // ast-grep-ignore: r -- debt\x28time): x\n}\n",
            ),
            (
                "n.rs",
                "fn f() {\n    // ast-grep-ignore: no-capability-literal-rust -- home\x28names): x\n}\n",
            ),
            (
                "n.go",
                "package p\n// ast-grep-ignore: no-capability-literal-go -- home\x28names): x\n",
            ),
            (
                "n.swift",
                "let s = \"x\" // a comment\n// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\n",
            ),
            (
                "i.rs",
                "fn f() {\n    debug_assert!(x); // ast-grep-ignore: no-debug-assert-outside-invariant -- ok\x28invariant): x\n}\n",
            ),
            (
                "f.rs",
                "struct S {\n    a: bool, // ast-grep-ignore: no-new-state-flag -- debt\x28flag): x\n}\n",
            ),
        ] {
            let mut counts = BTreeMap::new();
            count_marks(file, text.as_bytes(), &mut counts).expect(file);
            assert_eq!(counts.len(), 1, "{file}: counted {counts:?}");
        }
    }

    #[test]
    fn counters_own_files_count_no_mark() {
        let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for name in [
            "lib.rs",
            "main.rs",
            "cli.rs",
            "commits.rs",
            "lands.rs",
            "marks.rs",
            "measure.rs",
            "mutants.rs",
            "polls.rs",
            "process.rs",
            "smoke.rs",
            "suites.rs",
            "testlines.rs",
            "testlines_go.rs",
        ] {
            let bytes = std::fs::read(src_dir.join(name)).expect(name);
            let mut counts = BTreeMap::new();
            count_marks(name, &bytes, &mut counts).expect(name);
            assert!(counts.is_empty(), "{name}: counted {counts:?}");
        }
    }
}
