//! Static mark counter across Rust (`.rs`), Go (`.go`), and Swift (`.swift`) sources.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::ScorecardError;
use crate::rustlex::{RustTokenKind, lex_rust};
use crate::swiftlex::lex_swift;

/// One form of static lint mark counted by [`count_marks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkKind {
    /// File extensions inspected (e.g. `[".rs"]`).
    pub suffixes: &'static [&'static str],
    /// Known class names allowed under this kind.
    pub classes: &'static [&'static str],
    /// Metric prefix for `debt(<class>):` marks.
    pub prefix: &'static str,
    /// Metric prefix for `ok(<class>):` and `home(<class>):` marks.
    pub exempt: &'static str,
    /// Metric prefix for `bound(<class>):` marks, or empty if bounds are disallowed.
    pub bound: &'static str,
}

const RUST_REASON: MarkKind = MarkKind {
    suffixes: &[".rs"],
    classes: &[
        "time", "files", "process", "spawn", "wildcard", "expect", "index",
    ],
    prefix: "devloop.marked.rust.",
    exempt: "devloop.exempt.rust.",
    bound: "",
};

const RUST_TEST: MarkKind = MarkKind {
    suffixes: &[".rs"],
    classes: &["time"],
    prefix: "devloop.marked.rust_test.",
    exempt: "devloop.exempt.rust_test.",
    bound: "",
};

const RUST_TIMEOUT: MarkKind = MarkKind {
    suffixes: &[".rs"],
    classes: &["timeout"],
    prefix: "devloop.marked.rust_test.",
    exempt: "devloop.exempt.rust_test.",
    bound: "devloop.bound.rust_test.",
};

const GO_NOLINT: MarkKind = MarkKind {
    suffixes: &[".go"],
    classes: &["time", "files", "process", "cause"],
    prefix: "devloop.marked.go.",
    exempt: "devloop.exempt.go.",
    bound: "",
};

const NAMES_MARK: MarkKind = MarkKind {
    suffixes: &[".rs", ".go", ".swift"],
    classes: &["names"],
    prefix: "devloop.marked.",
    exempt: "devloop.exempt.",
    bound: "",
};

const fn rust_rule(classes: &'static [&'static str]) -> MarkKind {
    MarkKind {
        suffixes: &[".rs"],
        classes,
        prefix: "devloop.marked.",
        exempt: "devloop.exempt.",
        bound: "",
    }
}

const INVARIANT_MARK: MarkKind = rust_rule(&["invariant"]);
const STATE_FLAG_MARK: MarkKind = rust_rule(&["flag"]);
const DIGEST_MARK: MarkKind = rust_rule(&["digest"]);
const DURABLE_MARK: MarkKind = rust_rule(&["durable"]);

const ALL_MARK_KINDS: &[MarkKind] = &[
    RUST_REASON,
    RUST_TEST,
    RUST_TIMEOUT,
    GO_NOLINT,
    NAMES_MARK,
    INVARIANT_MARK,
    STATE_FLAG_MARK,
    DIGEST_MARK,
    DURABLE_MARK,
];

/// Returns every [`MarkKind`] counted across Rust, Go, and Swift sources.
pub fn mark_kinds() -> &'static [MarkKind] {
    ALL_MARK_KINDS
}

/// Returns every debt metric name produced by [`count_marks`].
pub fn mark_metrics() -> Vec<String> {
    kind_metrics(|k| k.prefix)
}

/// Returns every exemption metric name (`ok`/`home`) produced by [`count_marks`].
pub fn exempt_metrics() -> Vec<String> {
    kind_metrics(|k| k.exempt)
}

/// Returns every bound metric name (`bound`) produced by [`count_marks`].
pub fn bound_metrics() -> Vec<String> {
    kind_metrics(|k| k.bound)
}

fn kind_metrics(prefix: impl Fn(&MarkKind) -> &'static str) -> Vec<String> {
    let mut out = Vec::new();
    for k in ALL_MARK_KINDS {
        let p = prefix(k);
        if p.is_empty() {
            continue;
        }
        for c in k.classes {
            out.push(format!("{p}{c}"));
        }
    }
    out
}

/// Returns whether a path extension is inspected by [`count_marks`].
pub fn is_mark_file(name: &str) -> bool {
    matches!(
        Path::new(name).extension().and_then(|e| e.to_str()),
        Some("go" | "rs" | "swift")
    )
}

static MARK_REASON_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(debt|ok|home|bound)\(([0-9A-Za-z_]+)\):").unwrap_or_else(|_| unreachable!())
});
static TEST_MARK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^//[\t\n\f\r ]*ast-grep-ignore: ([^\t\n\f\r ]+) -- (debt|ok|home|bound)\(([0-9A-Za-z_]+)\):",
    )
    .unwrap_or_else(|_| unreachable!())
});
static NOLINT_MARK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^//nolint:[0-9A-Za-z_,]+ // (debt|ok|home|bound)\(([0-9A-Za-z_]+)\):")
        .unwrap_or_else(|_| unreachable!())
});

struct FoundMark {
    kind: &'static MarkKind,
    class: String,
    line: usize,
    form: String,
}

impl FoundMark {
    fn metric(&self) -> String {
        let prefix = match self.form.as_str() {
            "bound" => self.kind.bound,
            "debt" => self.kind.prefix,
            _ => self.kind.exempt,
        };
        format!("{prefix}{}", self.class)
    }
}

fn rule_kind(rule_id: &str) -> Option<&'static MarkKind> {
    match rule_id {
        "no-debug-assert-outside-invariant"
        | "no-debug-check-outside-invariant"
        | "proptest-names-an-invariant" => Some(&INVARIANT_MARK),
        "no-new-state-flag" => Some(&STATE_FLAG_MARK),
        "no-hand-rolled-sha256" => Some(&DIGEST_MARK),
        "no-silent-persistence-drop" => Some(&DURABLE_MARK),
        "no-real-timeout-in-tests" | "no-real-timeout-in-test-files" => Some(&RUST_TIMEOUT),
        id if id.starts_with("no-capability-literal-") => Some(&NAMES_MARK),
        _ => None,
    }
}

fn suppression(text: &str, line: usize, other: Option<&'static MarkKind>) -> Option<FoundMark> {
    let caps = TEST_MARK_RE.captures(text)?;
    let rule = caps.get(1)?.as_str();
    let form = caps.get(2)?.as_str().to_owned();
    let class = caps.get(3)?.as_str().to_owned();
    let kind = rule_kind(rule).or(other)?;
    Some(FoundMark {
        kind,
        class,
        line,
        form,
    })
}

/// Scans Go source text like `go/scanner` (`ScanComments`), emitting `(line, comment_text)`
/// for every line and block comment outside strings and rune literals.
pub(crate) fn scan_go_comments(text: &[u8]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    while i < text.len() {
        let b = text[i];
        match b {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'/' if text.get(i + 1).copied() == Some(b'/') => {
                let start = i;
                let start_line = line;
                while i < text.len() && text[i] != b'\n' {
                    i += 1;
                }
                // Match go/scanner: strip trailing '\r' from line comment literals.
                let end = if i > start && text[i - 1] == b'\r' {
                    i - 1
                } else {
                    i
                };
                out.push((
                    start_line,
                    String::from_utf8_lossy(&text[start..end]).into_owned(),
                ));
            }
            b'/' if text.get(i + 1).copied() == Some(b'*') => {
                let start = i;
                let start_line = line;
                i += 2;
                while i < text.len() {
                    if text[i] == b'\n' {
                        line += 1;
                        i += 1;
                    } else if text[i] == b'*' && text.get(i + 1).copied() == Some(b'/') {
                        i += 2;
                        break;
                    } else {
                        i += 1;
                    }
                }
                out.push((
                    start_line,
                    String::from_utf8_lossy(&text[start..i]).into_owned(),
                ));
            }
            b'`' => {
                i += 1;
                while i < text.len() && text[i] != b'`' {
                    if text[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                if i < text.len() {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < text.len() && text[i] != b'"' && text[i] != b'\n' {
                    if text[i] == b'\\' && i + 1 < text.len() {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if i < text.len() && text[i] == b'"' {
                    i += 1;
                }
            }
            b'\'' => {
                i += 1;
                while i < text.len() && text[i] != b'\'' && text[i] != b'\n' {
                    if text[i] == b'\\' && i + 1 < text.len() {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if i < text.len() && text[i] == b'\'' {
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    out
}

fn go_marks(text: &[u8]) -> Vec<FoundMark> {
    let mut out = Vec::new();
    for (line, lit) in scan_go_comments(text) {
        if let Some(caps) = NOLINT_MARK_RE.captures(&lit) {
            if let (Some(form), Some(class)) = (caps.get(1), caps.get(2)) {
                out.push(FoundMark {
                    kind: &GO_NOLINT,
                    class: class.as_str().to_owned(),
                    line,
                    form: form.as_str().to_owned(),
                });
            }
        } else if let Some(m) = suppression(&lit, line, None) {
            out.push(m);
        }
    }
    out
}

fn rust_marks(text: &[u8]) -> Vec<FoundMark> {
    let src = String::from_utf8_lossy(text);
    let tokens = lex_rust(&src);
    let mut out = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        if t.kind == RustTokenKind::LineComment {
            if let Some(m) = suppression(&t.text, t.line, Some(&RUST_TEST)) {
                out.push(m);
            }
        } else if t.is(RustTokenKind::Punct, "#") {
            let mut j = i + 1;
            if tokens
                .get(j)
                .is_some_and(|tok| tok.is(RustTokenKind::Punct, "!"))
            {
                j += 1;
            }
            let is_expect = tokens
                .get(j)
                .is_some_and(|tok| tok.is(RustTokenKind::Punct, "["))
                && tokens
                    .get(j + 1)
                    .is_some_and(|tok| tok.is(RustTokenKind::Ident, "expect"))
                && tokens
                    .get(j + 2)
                    .is_some_and(|tok| tok.is(RustTokenKind::Punct, "("));
            if !is_expect {
                continue;
            }
            let mut depth = 0isize;
            for k in (j + 2)..tokens.len() {
                let tok = &tokens[k];
                if tok.is(RustTokenKind::Punct, "(") {
                    depth += 1;
                } else if tok.is(RustTokenKind::Punct, ")") {
                    depth -= 1;
                } else if tok.is(RustTokenKind::Ident, "reason")
                    && tokens
                        .get(k + 1)
                        .is_some_and(|eq| eq.is(RustTokenKind::Punct, "="))
                    && let Some(val) = tokens.get(k + 2)
                    && val.kind == RustTokenKind::String
                    && let Some(caps) = MARK_REASON_RE.captures(&val.text)
                    && let (Some(form), Some(class)) = (caps.get(1), caps.get(2))
                {
                    out.push(FoundMark {
                        kind: &RUST_REASON,
                        class: class.as_str().to_owned(),
                        line: val.line,
                        form: form.as_str().to_owned(),
                    });
                }
                if depth == 0 {
                    break;
                }
            }
        }
    }
    out
}

fn swift_marks(text: &[u8]) -> Vec<FoundMark> {
    let src = String::from_utf8_lossy(text);
    let mut out = Vec::new();
    for c in lex_swift(&src) {
        if let Some(m) = suppression(&c.text, c.line, None) {
            out.push(m);
        }
    }
    out
}

/// Counts debt, exempt (`ok`/`home`), and `bound` marks in a single source file (`.rs`, `.go`,
/// `.swift`), adding them into `counts`.
pub fn count_marks(
    name: &str,
    text: &[u8],
    counts: &mut BTreeMap<String, usize>,
) -> Result<(), ScorecardError> {
    let ext = Path::new(name).extension().and_then(|e| e.to_str());
    let marks = match ext {
        Some("go") => go_marks(text),
        Some("rs") => rust_marks(text),
        Some("swift") => swift_marks(text),
        _ => return Ok(()),
    };
    for m in marks {
        if !m.kind.classes.contains(&m.class.as_str()) {
            return Err(ScorecardError::Message(format!(
                "{name}:{}: the mark names the class {:?}, which is not one of {}",
                m.line,
                m.class,
                m.kind.classes.join(", ")
            )));
        }
        if m.form == "bound" && m.kind.bound.is_empty() {
            return Err(ScorecardError::Message(format!(
                "{name}:{}: the mark is bound({}), and only a timeout rule's mark may be a bound",
                m.line, m.class
            )));
        }
        *counts.entry(m.metric()).or_insert(0) += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_and_durability_marks_are_not_interchangeable() {
        for (rule, wrong) in [
            ("no-hand-rolled-sha256", "durable"),
            ("no-silent-persistence-drop", "digest"),
            ("no-real-time-in-tests", "digest"),
        ] {
            let mark = format!("// ast-grep-ignore: {rule} -- debt({wrong}): planted");
            let mut counts = BTreeMap::new();
            let error =
                count_marks("src/lib.rs", mark.as_bytes(), &mut counts).expect_err("wrong class");
            assert!(
                error.to_string().contains("the mark names the class"),
                "{error}"
            );
            assert!(counts.is_empty());
        }
    }
}
