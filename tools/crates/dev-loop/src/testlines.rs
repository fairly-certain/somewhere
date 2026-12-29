//! Test line and test function counts across Rust, Go, and Go gate files.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Write;
use std::path::Path;

use sw_scorecard::{Line, RustToken, RustTokenKind, lex_rust};

use crate::measure::{GitFn, ReadFn};
use crate::testlines_go::go_tests;
use crate::{DevLoopError, line_count};

/// Metric reporting Rust test lines.
pub(crate) const METRIC_LINES_RUST: &str = "devloop.tests.lines.rust";
/// Metric reporting Go test lines.
pub(crate) const METRIC_LINES_GO: &str = "devloop.tests.lines.go";
/// Metric reporting Go gate lines.
pub(crate) const METRIC_LINES_GATES: &str = "devloop.tests.lines.gates";
/// Metric reporting Rust test count.
pub(crate) const METRIC_COUNT_RUST: &str = "devloop.tests.count.rust";
/// Metric reporting Go test count.
pub(crate) const METRIC_COUNT_GO: &str = "devloop.tests.count.go";
/// Metric reporting Go gate test count.
pub(crate) const METRIC_COUNT_GATES: &str = "devloop.tests.count.gates";

const GATES_DIRS: &[&str] = &["tools/internal/gates/", "cli/internal/gates/"];
const GO_MODULE_DIRS: &[&str] = &["clients/cli/", "runtime/", "tools/", "cli/"];

/// Physical lines, test counts, and file counts per language bucket.
#[derive(Debug, Clone, Default)]
pub(crate) struct TestCounts {
    pub(crate) lines: BTreeMap<&'static str, usize>,
    pub(crate) tests: BTreeMap<&'static str, usize>,
    pub(crate) files: BTreeMap<&'static str, usize>,
}

/// Counts tracked Rust, Go, and gate test code and emits the six `devloop.tests.*` lines.
pub(crate) fn test_lines(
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
    ])?;
    let names: Vec<&str> = out.split('\0').filter(|s| !s.is_empty()).collect();
    let counts = count_tests(&names, read)?;
    let _ = writeln!(
        log,
        "sw-dev-loop: counted the test code of {} Rust, {} Go and {} gate files",
        counts.files.get("rust").copied().unwrap_or(0),
        counts.files.get("go").copied().unwrap_or(0),
        counts.files.get("gates").copied().unwrap_or(0),
    );
    let mut lines = Vec::with_capacity(6);
    for (kind, metric) in [
        ("rust", METRIC_LINES_RUST),
        ("go", METRIC_LINES_GO),
        ("gates", METRIC_LINES_GATES),
    ] {
        lines.push(Line {
            metric: metric.to_owned(),
            value: counts.lines.get(kind).copied().unwrap_or(0) as f64,
            unit: "count".to_owned(),
            stat: "value".to_owned(),
            n: (counts.files.get(kind).copied().unwrap_or(0) as i64).max(1),
            ..Line::default()
        });
    }
    for (kind, metric) in [
        ("rust", METRIC_COUNT_RUST),
        ("go", METRIC_COUNT_GO),
        ("gates", METRIC_COUNT_GATES),
    ] {
        lines.push(Line {
            metric: metric.to_owned(),
            value: counts.tests.get(kind).copied().unwrap_or(0) as f64,
            unit: "count".to_owned(),
            stat: "value".to_owned(),
            n: (counts.files.get(kind).copied().unwrap_or(0) as i64).max(1),
            ..Line::default()
        });
    }
    Ok(lines)
}

/// Applies the test-line counting rules to tracked file paths `names`.
pub(crate) fn count_tests(names: &[&str], read: &ReadFn<'_>) -> Result<TestCounts, DevLoopError> {
    let mut counts = TestCounts::default();
    let mut texts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut rust = Vec::new();

    for &name in names {
        let kind = if name.ends_with(".rs") {
            "rust"
        } else if GATES_DIRS.iter().any(|p| name.starts_with(p)) && name.ends_with(".go") {
            "gates"
        } else if GO_MODULE_DIRS.iter().any(|p| name.starts_with(p))
            && name.ends_with("_test.go")
            && !name.split('/').any(|seg| seg == "testdata")
        {
            "go"
        } else {
            continue;
        };
        let Some(text) = read(name)? else {
            continue;
        };
        if kind == "rust" {
            rust.push(name.to_owned());
            texts.insert(name.to_owned(), text);
            continue;
        }
        *counts.files.entry(kind).or_insert(0) += 1;
        *counts.lines.entry(kind).or_insert(0) += line_count(&text);
        if name.ends_with("_test.go") {
            let n = go_tests(name, &text)?;
            *counts.tests.entry(kind).or_insert(0) += n;
        }
    }

    if rust.is_empty() {
        return Ok(counts);
    }
    let members = workspace_members(read)?;
    rust.retain(|name| members.iter().any(|m| name.starts_with(&format!("{m}/"))));
    let (lines, tests) = rust_test_lines(&rust, &texts);
    counts.files.insert("rust", rust.len());
    counts.lines.insert("rust", lines);
    counts.tests.insert("rust", tests);
    Ok(counts)
}

fn workspace_members(read: &ReadFn<'_>) -> Result<Vec<String>, DevLoopError> {
    let bytes = read("Cargo.toml")?.ok_or_else(|| DevLoopError::msg("Cargo.toml is missing"))?;
    let text = String::from_utf8(bytes)
        .map_err(|e| DevLoopError::msg(format!("Cargo.toml: invalid UTF-8: {e}")))?;
    let Some((_, rest)) = text.split_once("\nmembers = [") else {
        return Err(DevLoopError::msg(
            "the root Cargo.toml lists no workspace members",
        ));
    };
    let Some((list, _)) = rest.split_once(']') else {
        return Err(DevLoopError::msg(
            "the root Cargo.toml's workspace members list does not end",
        ));
    };
    let mut members = Vec::new();
    for raw in list.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let member = line.trim_end_matches(',').trim_matches('"');
        if member.is_empty() || member.contains(['*', '?', '[', '"', ' ']) {
            return Err(DevLoopError::msg(format!(
                "the root Cargo.toml's member {line:?} is not a plain folder"
            )));
        }
        members.push(member.to_owned());
    }
    Ok(members)
}

fn test_file(name: &str) -> bool {
    let path = Path::new(name);
    let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let dir = path.parent().and_then(|s| s.to_str()).unwrap_or("");
    dir.split('/').any(|seg| seg == "tests") || base == "tests.rs" || base.ends_with("_tests.rs")
}

fn rust_test_lines(names: &[String], texts: &BTreeMap<String, Vec<u8>>) -> (usize, usize) {
    let tracked: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    let mut items: BTreeMap<&str, usize> = BTreeMap::new();
    let mut test_mods: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut all_mods: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut inner_test: BTreeSet<&str> = BTreeSet::new();
    let mut tests = 0usize;

    for name in names {
        let text = texts.get(name.as_str()).map(Vec::as_slice).unwrap_or(&[]);
        let src = String::from_utf8_lossy(text);
        let tokens = lex_rust(&src);
        tests += count_test_attributes(&tokens);
        if inner_test_only(&tokens) {
            inner_test.insert(name.as_str());
        }
        let (n, in_test, all) = cfg_test_items(&tokens);
        items.insert(name.as_str(), n);
        test_mods.insert(
            name.as_str(),
            in_test.into_iter().flat_map(|m| m.files(name)).collect(),
        );
        all_mods.insert(
            name.as_str(),
            all.into_iter().flat_map(|m| m.files(name)).collect(),
        );
    }

    let mut whole: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    let push_if_tracked =
        |name: &str, whole: &mut BTreeSet<String>, queue: &mut VecDeque<String>| {
            if tracked.contains(name) && whole.insert(name.to_owned()) {
                queue.push_back(name.to_owned());
            }
        };
    for name in names {
        if test_file(name) || inner_test.contains(name.as_str()) {
            push_if_tracked(name, &mut whole, &mut queue);
        }
        if let Some(files) = test_mods.get(name.as_str()) {
            for f in files {
                push_if_tracked(f, &mut whole, &mut queue);
            }
        }
    }
    while let Some(name) = queue.pop_front() {
        if let Some(files) = all_mods.get(name.as_str()) {
            for f in files {
                push_if_tracked(f, &mut whole, &mut queue);
            }
        }
    }

    let mut lines = 0usize;
    for name in names {
        if whole.contains(name) {
            let text = texts.get(name.as_str()).map(Vec::as_slice).unwrap_or(&[]);
            lines += line_count(text);
        } else {
            lines += items.get(name.as_str()).copied().unwrap_or(0);
        }
    }
    (lines, tests)
}

fn count_test_attributes(tokens: &[RustToken]) -> usize {
    let mut n = 0usize;
    for i in 0..tokens.len().saturating_sub(3) {
        if !tokens[i].is(RustTokenKind::Punct, "#") || !tokens[i + 1].is(RustTokenKind::Punct, "[")
        {
            continue;
        }
        let mut j = i + 2;
        if tokens[j].is(RustTokenKind::Ident, "tokio")
            && j + 3 < tokens.len()
            && tokens[j + 1].is(RustTokenKind::Punct, ":")
            && tokens[j + 2].is(RustTokenKind::Punct, ":")
        {
            j += 3;
        }
        if j + 1 < tokens.len()
            && tokens[j].is(RustTokenKind::Ident, "test")
            && (tokens[j + 1].is(RustTokenKind::Punct, "]")
                || tokens[j + 1].is(RustTokenKind::Punct, "("))
        {
            n += 1;
        }
    }
    n
}

struct ModuleDecl {
    name: String,
    path: String,
}

impl ModuleDecl {
    fn files(&self, from: &str) -> Vec<String> {
        let from_path = Path::new(from);
        let mut dir = from_path
            .parent()
            .and_then(|p| p.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(".")
            .to_owned();
        if !self.path.is_empty() {
            return vec![join_posix(&dir, &self.path)];
        }
        let base = from_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(base, "lib.rs" | "main.rs" | "mod.rs") {
            let stem = base.strip_suffix(".rs").unwrap_or(base);
            dir = join_posix(&dir, stem);
        }
        vec![
            join_posix(&dir, &format!("{}.rs", self.name)),
            join_posix(&dir, &format!("{}/mod.rs", self.name)),
        ]
    }
}

fn join_posix(a: &str, b: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in a.split('/').chain(b.split('/')) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

fn cfg_test_items(tokens: &[RustToken]) -> (usize, Vec<ModuleDecl>, Vec<ModuleDecl>) {
    let mut declared: BTreeMap<usize, ModuleDecl> = BTreeMap::new();
    for k in 2..tokens.len() {
        if tokens[k].is(RustTokenKind::Punct, ";")
            && tokens[k - 2].is(RustTokenKind::Ident, "mod")
            && tokens[k - 1].kind == RustTokenKind::Ident
        {
            declared.insert(
                k,
                ModuleDecl {
                    name: tokens[k - 1].text.clone(),
                    path: String::new(),
                },
            );
        }
    }

    let mut lines = 0usize;
    let mut test_mods = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        if !tokens[i].is(RustTokenKind::Punct, "#") {
            i += 1;
            continue;
        }
        let start = tokens[i].line;
        let mut test_only = false;
        let mut path_attr = String::new();
        let mut j = i;
        while j + 1 < tokens.len()
            && tokens[j].is(RustTokenKind::Punct, "#")
            && tokens[j + 1].is(RustTokenKind::Punct, "[")
        {
            let end = closing(tokens, j + 1);
            let attr = if j + 2 <= end {
                &tokens[j + 2..end]
            } else {
                &[]
            };
            test_only = test_only || test_only_cfg(attr);
            if attr.len() == 3
                && attr[0].is(RustTokenKind::Ident, "path")
                && attr[1].is(RustTokenKind::Punct, "=")
                && attr[2].kind == RustTokenKind::String
            {
                path_attr.clone_from(&attr[2].text);
            }
            j = end + 1;
        }
        if j == i {
            i += 1;
            continue;
        }
        let (end, decl_opt) = item_end(tokens, j);
        if let Some(mut decl) = decl_opt {
            decl.path = path_attr;
            if test_only {
                test_mods.push(ModuleDecl {
                    name: decl.name.clone(),
                    path: decl.path.clone(),
                });
            }
            declared.insert(end, decl);
        }
        if !test_only {
            i = j;
            continue;
        }
        if let Some(tok) = tokens.get(end) {
            lines += tok.line.saturating_sub(start) + 1;
        }
        i = end + 1;
    }

    let all_mods: Vec<ModuleDecl> = declared.into_values().collect();
    (lines, test_mods, all_mods)
}

fn closing(tokens: &[RustToken], open: usize) -> usize {
    let mut depth = 0isize;
    for (k, tok) in tokens.iter().enumerate().skip(open) {
        if tok.kind != RustTokenKind::Punct {
            continue;
        }
        match tok.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                depth -= 1;
                if depth == 0 {
                    return k;
                }
            }
            _ => {}
        }
    }
    tokens.len().saturating_sub(1)
}

fn item_end(tokens: &[RustToken], start: usize) -> (usize, Option<ModuleDecl>) {
    let mut angles = 0isize;
    let mut k = start;
    while k < tokens.len() {
        let t = &tokens[k];
        if t.is(RustTokenKind::Punct, ";") {
            let decl = if k >= 2
                && tokens[k - 2].is(RustTokenKind::Ident, "mod")
                && tokens[k - 1].kind == RustTokenKind::Ident
            {
                Some(ModuleDecl {
                    name: tokens[k - 1].text.clone(),
                    path: String::new(),
                })
            } else {
                None
            };
            return (k, decl);
        }
        if t.is(RustTokenKind::Punct, "{") {
            return (closing(tokens, k), None);
        }
        if t.is(RustTokenKind::Punct, "(") || t.is(RustTokenKind::Punct, "[") {
            k = closing(tokens, k) + 1;
            continue;
        }
        if t.is(RustTokenKind::Punct, ")")
            || t.is(RustTokenKind::Punct, "]")
            || t.is(RustTokenKind::Punct, "}")
        {
            return (k.saturating_sub(1).max(start), None);
        }
        if t.is(RustTokenKind::Punct, "<") {
            angles += 1;
        } else if t.is(RustTokenKind::Punct, ">")
            && (k == 0
                || (!tokens[k - 1].is(RustTokenKind::Punct, "-")
                    && !tokens[k - 1].is(RustTokenKind::Punct, "=")))
        {
            angles -= 1;
        } else if t.is(RustTokenKind::Punct, ",") && angles <= 0 {
            return (k, None);
        }
        k += 1;
    }
    (tokens.len().saturating_sub(1), None)
}

fn inner_test_only(tokens: &[RustToken]) -> bool {
    let mut i = 0usize;
    while i + 2 < tokens.len() {
        if matches!(
            tokens[i].kind,
            RustTokenKind::LineComment | RustTokenKind::DocComment | RustTokenKind::BlockComment
        ) {
            i += 1;
        } else if tokens[i].is(RustTokenKind::Punct, "#")
            && tokens[i + 1].is(RustTokenKind::Punct, "!")
            && tokens[i + 2].is(RustTokenKind::Punct, "[")
        {
            let end = closing(tokens, i + 2);
            let attr = if i + 3 <= end {
                &tokens[i + 3..end]
            } else {
                &[]
            };
            if test_only_cfg(attr) {
                return true;
            }
            i = end + 1;
        } else {
            return false;
        }
    }
    false
}

fn test_only_cfg(attr: &[RustToken]) -> bool {
    if attr.len() < 4
        || !attr[0].is(RustTokenKind::Ident, "cfg")
        || !attr[1].is(RustTokenKind::Punct, "(")
    {
        return false;
    }
    let inner = &attr[2..attr.len() - 1];
    if inner.len() == 1 && inner[0].is(RustTokenKind::Ident, "test") {
        return true;
    }
    if inner.len() < 3
        || !inner[0].is(RustTokenKind::Ident, "all")
        || !inner[1].is(RustTokenKind::Punct, "(")
    {
        return false;
    }
    let mut depth = 0isize;
    for k in 2..inner.len() - 1 {
        let t = &inner[k];
        if t.is(RustTokenKind::Punct, "(") {
            depth += 1;
        } else if t.is(RustTokenKind::Punct, ")") {
            depth -= 1;
        } else if depth == 0
            && t.is(RustTokenKind::Ident, "test")
            && (k + 1 == inner.len() - 1 || inner[k + 1].is(RustTokenKind::Punct, ","))
            && (k == 2 || inner[k - 1].is(RustTokenKind::Punct, ","))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measure::{Deps, measure};
    use crate::suites::SuiteReports;
    use crate::test_support::{
        FakeRepo, baseline_reviews, no_edit_fn, no_smoke, no_unedit, one_commit,
    };

    fn fixture_tree() -> BTreeMap<&'static str, &'static str> {
        [
            (
                "Cargo.toml",
                "[workspace]\nexclude = [\"fuzz\"]\nmembers = [\n    \"crates/a\",\n    # a comment\n    \"crates/b\",\n]\n",
            ),
            (
                "crates/a/src/lib.rs",
                "pub fn f() {}\n#[cfg(any(test, feature = \"x\"))]\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { let s = \"#[test] }\"; }\n    #[tokio::test(flavor = \"multi_thread\")]\n    async fn u() {}\n}\n#[cfg(all(feature = \"faults\", test))]\nfn g() {}\n#[cfg(test)] mod planted;\n",
            ),
            (
                "crates/a/src/planted.rs",
                "mod deep;\nfn p() {}\n// end\n",
            ),
            ("crates/a/src/planted/deep.rs", "fn d() {}"),
            (
                "crates/a/src/b.rs",
                "#[cfg(all(unix, not(test)))]\nfn shipped() {}\nconst X: [u8; 2] = [1, 2];\n#[cfg(test)]\n#[allow(dead_code)]\nconst Y: [u8; 2] = [1, 2];\n#[cfg(test)] mod inner;\n",
            ),
            ("crates/a/src/b/inner.rs", "#[test]\nfn i() {}\n"),
            ("crates/a/src/x/tests.rs", "fn a() {}\n"),
            ("crates/a/src/journal_tests.rs", "fn a() {}\nfn b() {}\n"),
            (
                "crates/a/tests/it.rs",
                "#[test]\nfn it() {}\nfn helper() {}\n",
            ),
            ("crates/b/src/main.rs", "fn main() {}\n"),
            ("fuzz/tests/f.rs", "#[test]\nfn f() {}\n"),
            ("other/src/lib.rs", "#[cfg(test)]\nmod tests {}\n"),
            (
                "cli/internal/cli/a_test.go",
                "package cli\n\nfunc Test(t *T)      {}\nfunc TestA(t *T)     {}\nfunc TestÄ(t *T)     {}\nfunc TestMain(m *M)  {}\nfunc Testa(t *T)     {}\nfunc (s) TestB(t *T) {}\n",
            ),
            ("cli/internal/cli/a.go", "package cli\n"),
            ("cli/testdata/x_test.go", "package x\nfunc TestX(t *T) {}\n"),
            ("clients/y_test.go", "package y\nfunc TestY(t *T) {}\n"),
            ("cli/internal/gates/harness.go", "package gates\n\n"),
            (
                "cli/internal/gates/g_test.go",
                "package gates_test\nfunc TestG(t *T) {}\nfunc helper() {}",
            ),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn test_lines_count_the_fixture_tree_by_the_rules() {
        let tree = fixture_tree();
        let mut names: Vec<&str> = tree.keys().copied().collect();
        names.push("crates/a/tests/gone.rs");
        let read = |name: &str| Ok(tree.get(name).map(|s| s.as_bytes().to_vec()));
        let c = count_tests(&names, &read).expect("count_tests");
        assert_eq!(c.lines.get("rust").copied(), Some(27));
        assert_eq!(c.tests.get("rust").copied(), Some(4));
        assert_eq!(c.files.get("rust").copied(), Some(9));
        assert_eq!(c.lines.get("go").copied(), Some(8));
        assert_eq!(c.tests.get("go").copied(), Some(3));
        assert_eq!(c.files.get("go").copied(), Some(1));
        assert_eq!(c.lines.get("gates").copied(), Some(5));
        assert_eq!(c.tests.get("gates").copied(), Some(1));
        assert_eq!(c.files.get("gates").copied(), Some(2));
    }

    #[test]
    fn test_lines_each_rule() {
        let members = "[workspace]\nmembers = [\n    \"c\",\n]\n";
        type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, usize, usize);
        let cases: Vec<Case<'_>> = vec![
            (
                "an inline cfg(test) module",
                vec![("c/src/lib.rs", "fn a() {}\n#[cfg(test)]\nmod t {\n}\n")],
                3,
                0,
            ),
            (
                "a cfg(test) item on one line",
                vec![("c/src/lib.rs", "#[cfg(test)] fn a() {}\n")],
                1,
                0,
            ),
            (
                "cfg(any(test)) is not test-only",
                vec![("c/src/lib.rs", "#[cfg(any(test, fuzz))]\nmod t {}\n")],
                0,
                0,
            ),
            (
                "cfg(not(test)) inside all is not",
                vec![("c/src/lib.rs", "#[cfg(all(unix, not(test)))]\nmod t {}\n")],
                0,
                0,
            ),
            (
                "cfg(all(test, ..)) is",
                vec![("c/src/lib.rs", "#[cfg(all(test, unix))]\nmod t {}\n")],
                2,
                0,
            ),
            (
                "a cfg(test) struct field",
                vec![(
                    "c/src/lib.rs",
                    "struct S {\n    a: u8,\n    #[cfg(test)]\n    b: Vec<(u8, u8)>,\n    c: u8,\n}\n",
                )],
                2,
                0,
            ),
            (
                "a cfg(test) last field with no comma",
                vec![(
                    "c/src/lib.rs",
                    "struct S {\n    #[cfg(test)]\n    b: HashMap<u8, u8>\n}\n",
                )],
                2,
                0,
            ),
            (
                "a cfg(test) enum variant",
                vec![(
                    "c/src/lib.rs",
                    "enum E {\n    #[cfg(test)]\n    V(u8),\n    W,\n}\n",
                )],
                2,
                0,
            ),
            (
                "a cfg(test) fn with generics",
                vec![(
                    "c/src/lib.rs",
                    "#[cfg(test)]\nfn f<A, B>() -> u8 {\n    0\n}\n",
                )],
                4,
                0,
            ),
            (
                "an inner #![cfg(test)]",
                vec![("c/src/lib.rs", "//! doc\n#![cfg(test)]\nfn a() {}\n")],
                3,
                0,
            ),
            (
                "an inner #![allow] is not",
                vec![("c/src/lib.rs", "#![allow(dead_code)]\nfn a() {}\n")],
                0,
                0,
            ),
            (
                "a nested cfg(test) inside an impl",
                vec![(
                    "c/src/lib.rs",
                    "impl A {\n    #[cfg(test)]\n    fn t() {}\n}\n",
                )],
                2,
                0,
            ),
            (
                "a test-only module file beside lib.rs",
                vec![
                    ("c/src/lib.rs", "#[cfg(test)]\nmod m;\n"),
                    ("c/src/m.rs", "a\nb\n"),
                ],
                4,
                0,
            ),
            (
                "a test-only module's mod.rs",
                vec![
                    ("c/src/lib.rs", "#[cfg(test)]\nmod m;\n"),
                    ("c/src/m/mod.rs", "a\n"),
                ],
                3,
                0,
            ),
            (
                "a test-only module under a file's folder",
                vec![
                    ("c/src/a.rs", "#[cfg(test)]\nmod m;\n"),
                    ("c/src/a/m.rs", "a\n"),
                ],
                3,
                0,
            ),
            (
                "a test-only module by #[path]",
                vec![
                    ("c/src/a.rs", "#[cfg(test)]\n#[path = \"t/x.rs\"]\nmod m;\n"),
                    ("c/src/t/x.rs", "a\n"),
                ],
                4,
                0,
            ),
            (
                "an ordinary module is not test code",
                vec![("c/src/lib.rs", "mod m;\n"), ("c/src/m.rs", "a\n")],
                0,
                0,
            ),
            ("a tests folder", vec![("c/tests/a/b.rs", "a\nb")], 2, 0),
            (
                "tests.rs and _tests.rs",
                vec![("c/src/tests.rs", "a\n"), ("c/src/x_tests.rs", "b\n")],
                2,
                0,
            ),
            (
                "a test in a string or a comment",
                vec![("c/src/lib.rs", "// #[test]\nconst S: &str = \"#[test]\";\n")],
                0,
                0,
            ),
            (
                "#[test], #[tokio::test] and #[tokio::test(..)]",
                vec![(
                    "c/src/lib.rs",
                    "#[test]\n#[tokio::test]\n#[tokio::test(start_paused = true)]\n#[testing]\n",
                )],
                0,
                3,
            ),
        ];
        for (name, files, want_lines, want_tests) in cases {
            let mut map: BTreeMap<&str, &str> = files.into_iter().collect();
            map.insert("Cargo.toml", members);
            let names: Vec<&str> = map.keys().copied().collect();
            let read = |p: &str| Ok(map.get(p).map(|s| s.as_bytes().to_vec()));
            let c = count_tests(&names, &read).expect(name);
            assert_eq!(
                (
                    c.lines.get("rust").copied().unwrap_or(0),
                    c.tests.get("rust").copied().unwrap_or(0)
                ),
                (want_lines, want_tests),
                "{name}"
            );
        }

        let glob_read = |p: &str| match p {
            "Cargo.toml" => Ok(Some(b"[workspace]\nmembers = [\"crates/*\"]\n".to_vec())),
            _ => Ok(Some(Vec::new())),
        };
        assert!(count_tests(&["c/src/lib.rs"], &glob_read).is_err());
    }

    #[test]
    fn measure_writes_the_test_lines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reviews = baseline_reviews(&dir);
        let tree = fixture_tree();
        let names = tree.keys().copied().collect::<Vec<_>>().join("\0");
        let repo = FakeRepo {
            log: one_commit(),
            files: names,
            ..FakeRepo::default()
        };
        let mut git = repo.git_fn();
        let read = |name: &str| Ok(tree.get(name).map(|s| s.as_bytes().to_vec()));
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
            read: &read,
            smoke: &mut smoke,
            edit: &mut edit,
            unedit: &mut unedit,
            log: &mut log,
        };
        let lines = measure(&mut d, "HEAD", &reviews, 0).expect("measure");
        let got: Vec<String> = lines
            .into_iter()
            .filter(|l| l.metric.starts_with("devloop.tests."))
            .map(|l| {
                assert_eq!(l.run, sw_scorecard::RUN_DEV_LOOP);
                assert_eq!(l.unit, "count");
                format!("{}={}", l.metric, crate::fmt_g(l.value))
            })
            .collect();
        assert_eq!(
            got,
            vec![
                format!("{METRIC_LINES_RUST}=27"),
                format!("{METRIC_LINES_GO}=8"),
                format!("{METRIC_LINES_GATES}=5"),
                format!("{METRIC_COUNT_RUST}=4"),
                format!("{METRIC_COUNT_GO}=3"),
                format!("{METRIC_COUNT_GATES}=1"),
            ]
        );
    }
}
