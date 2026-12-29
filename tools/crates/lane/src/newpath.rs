//! New-path admission rules, config-file registry, safe display quoting, and APFS folding.

use std::collections::{BTreeMap, BTreeSet};

use crate::LaneError;
use crate::map::{MAP_FILE, Map, ORCHESTRATOR, Rule};

/// Names that change what a check or build does wherever they appear.
const CHECK_CONFIG: &[(&str, &str)] = &[
    ("Cargo.toml", "cargo"),
    ("Cargo.lock", "cargo"),
    ("build.rs", "cargo (a build script runs at build time)"),
    (
        ".cargo/",
        "cargo (.cargo/config and config.toml), cargo-mutants (.cargo/mutants.toml)",
    ),
    ("rust-toolchain", "rustup"),
    ("rust-toolchain.toml", "rustup"),
    ("clippy.toml", "clippy"),
    (".clippy.toml", "clippy"),
    ("rustfmt.toml", "rustfmt"),
    (".rustfmt.toml", "rustfmt"),
    ("deny.toml", "cargo-deny"),
    ("boundary.toml", "the boundary tests (testing/boundary)"),
    ("typos.toml", "typos"),
    ("_typos.toml", "typos"),
    (".typos.toml", "typos"),
    ("pyproject.toml", "typos, uv"),
    ("uv.toml", "uv"),
    ("ruff.toml", "ruff"),
    (".ruff.toml", "ruff"),
    ("conftest.py", "pytest"),
    ("pytest.ini", "pytest"),
    ("setup.cfg", "setuptools, pytest"),
    ("tox.ini", "tox, pytest"),
    (".python-version", "pyenv, uv"),
    ("pyrightconfig.json", "pyright"),
    ("sgconfig.yml", "ast-grep"),
    ("sgconfig.yaml", "ast-grep"),
    ("go.mod", "go"),
    ("go.sum", "go"),
    ("go.work", "go"),
    ("go.work.sum", "go"),
    (".golangci.yml", "golangci-lint"),
    (".golangci.yaml", "golangci-lint"),
    (".golangci.toml", "golangci-lint"),
    (".golangci.json", "golangci-lint"),
    (".gitleaks.toml", "gitleaks"),
    (".gitleaksignore", "gitleaks"),
    (".shellcheckrc", "shellcheck"),
    ("shellcheckrc", "shellcheck"),
    ("lychee.toml", "lychee"),
    (".lycheeignore", "lychee"),
    (".config/", "nextest, cargo-mutants"),
    (".github/", "GitHub Actions"),
    (".gitignore", "git, ripgrep, typos, ast-grep"),
    (".ignore", "ripgrep, typos, ast-grep"),
    (".rgignore", "ripgrep"),
    (".gitattributes", "git"),
    (".gitmodules", "git"),
    (".mailmap", "git"),
    (".editorconfig", "editors and formatters"),
    ("mise.toml", "mise"),
    (".mise.toml", "mise"),
    (".tool-versions", "mise, asdf"),
    (".envrc", "direnv"),
    ("package.json", "npm"),
    (".npmrc", "npm"),
    ("package-lock.json", "npm"),
    ("npm-shrinkwrap.json", "npm"),
    ("pnpm-lock.yaml", "pnpm"),
    ("pnpm-workspace.yaml", "pnpm"),
    ("yarn.lock", "yarn"),
    (".yarnrc.yml", "yarn"),
    (".pre-commit-config.yaml", "pre-commit"),
    ("Makefile", "make"),
    ("GNUmakefile", "make"),
    ("makefile", "make"),
    ("Dockerfile", "docker"),
    (".dockerignore", "docker"),
    ("AGENTS.md", "agents"),
    ("CLAUDE.md", "agents"),
];

pub(crate) struct ConfigNames {
    pub(crate) rule_dirs: Vec<String>,
}

impl ConfigNames {
    pub(crate) fn of(&self, path: &str) -> Option<&'static str> {
        let is_dir = path.ends_with('/');
        let trimmed = path.strip_suffix('/').unwrap_or(path);
        let elements: Vec<&str> = trimmed.split('/').collect();
        for (i, element) in elements.iter().enumerate() {
            let folder = i + 1 < elements.len() || is_dir;
            let folded_el = fold(element);
            for &(name, tool) in CHECK_CONFIG {
                let (want, want_dir) = match name.strip_suffix('/') {
                    Some(base) => (base, true),
                    None => (name, false),
                };
                if folded_el == fold(want) && (!want_dir || folder) {
                    return Some(tool);
                }
            }
        }
        let folded_path = fold(path);
        for dir in &self.rule_dirs {
            let fd = fold(dir);
            if folded_path == fd || folded_path.starts_with(&format!("{fd}/")) {
                return Some("ast-grep (a rule folder sgconfig.yml names)");
            }
        }
        if elements.first().is_some_and(|first| first.starts_with('.')) {
            return Some("a root dotfile or dot folder, which a tool may read");
        }
        None
    }
}

pub(crate) fn rule_dirs_of(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_rules = false;
    for line in text.split('\n') {
        let trimmed = line.trim();
        if line.starts_with("ruleDirs:") {
            in_rules = true;
        } else if !line.starts_with(' ') && !line.starts_with('-') && !trimmed.is_empty() {
            in_rules = false;
        }
        if let Some(dir) = trimmed.strip_prefix("- testDir:") {
            out.push(dir.trim().to_owned());
        } else if in_rules && let Some(dir) = trimmed.strip_prefix("- ") {
            out.push(dir.trim().to_owned());
        }
    }
    out
}

pub(crate) fn bad_name(path: &str) -> &'static str {
    unsafe_name(path, false)
}

pub(crate) fn unsafe_name(path: &str, globs: bool) -> &'static str {
    let special: &[char] = if globs {
        &[
            '$', '`', '\'', '"', '\\', ';', '&', '|', '<', '>', '[', ']', '{', '}', '=',
        ]
    } else {
        &[
            '$', '`', '\'', '"', '\\', ';', '&', '|', '<', '>', '[', ']', '{', '}', '=', '*', '?',
        ]
    };
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    for element in trimmed.split('/') {
        if element.chars().any(hidden_char) {
            return "an element holds a format, bidirectional, private-use, surrogate or unassigned character, which a terminal may hide or reorder";
        }
        if element.chars().any(char::is_whitespace) {
            return "an element holds a space, which a list of names cannot tell from a separator";
        }
        if element.chars().any(char::is_control) {
            return "an element holds a control character";
        }
        if element.contains(special) {
            return if globs {
                "an element holds one of $`'\"\\;&|<>[]{}="
            } else {
                "an element holds one of $`'\"\\;&|<>[]{}=*?"
            };
        }
        if element.starts_with('-') || element.starts_with('~') {
            return "an element begins with - or ~";
        }
        if fold(element) == fold(".git") {
            return "a .git element";
        }
    }
    ""
}

/// Answers whether a terminal may hide `c` or reorder text around it: format characters (`Cf`),
/// private-use (`Co`), noncharacters, and common unassigned code points.
fn hidden_char(c: char) -> bool {
    let u = u32::from(c);
    // Format characters (Cf).
    if matches!(
        u,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    ) {
        return true;
    }
    // Private-use areas (Co).
    if matches!(u, 0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD) {
        return true;
    }
    // Noncharacters and known unassigned slots (Cn).
    if matches!(u, 0xFDD0..=0xFDEF | 0x0378..=0x0379 | 0x0380..=0x0383 | 0x038B | 0x038D | 0x03A2)
        || (u & 0xFFFE) == 0xFFFE
    {
        return true;
    }
    // Reject anything that is not ASCII graphic/space, control, alphabetic, numeric, whitespace,
    // or a known combining/punctuation/symbol range.
    if c.is_ascii() || c.is_alphabetic() || c.is_numeric() || c.is_whitespace() || c.is_control() {
        return false;
    }
    // Combining marks (Mn/Mc/Me), common punctuation, and symbols.
    if matches!(
        u,
        0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x2010..=0x2027
            | 0x2030..=0x205E
            | 0x2070..=0x20CF
            | 0x20D0..=0x20FF
            | 0x2100..=0x2BFF
            | 0x3000..=0x303F
            | 0xFE00..=0xFE0F
            | 0xFE10..=0xFE6F
            | 0xFF01..=0xFFEF
    ) {
        return false;
    }
    true
}

/// Formats `path` safely for terminal output: unchanged when printable ASCII without space or
/// quote, else quoted with non-ASCII and control characters escaped.
pub fn display(path: &str) -> String {
    if path
        .chars()
        .all(|c| c > ' ' && c <= '~' && c != '"' && c != '\'' && c != '\\')
    {
        return path.to_owned();
    }
    quote_ascii(path)
}

/// Formats `s` like Go's `%+q` (double-quoted with non-ASCII and control characters escaped).
pub(crate) fn quote_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0b' => out.push_str("\\v"),
            '\x0c' => out.push_str("\\f"),
            c if (' '..='~').contains(&c) => out.push(c),
            c => {
                let code = u32::from(c);
                if code <= 0xFFFF {
                    out.push_str(&format!("\\u{code:04x}"));
                } else {
                    out.push_str(&format!("\\U{code:08x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

/// Minimal NFC composition for common combining sequences paired with simple case folding,
/// matching APFS path comparison semantics for `lanes.toml` collision checks.
pub(crate) fn fold(s: &str) -> String {
    let composed = compose_common_nfc(s);
    let mut out = String::with_capacity(composed.len());
    for c in composed.chars() {
        match c {
            '\u{212a}' => out.push('k'),        // Kelvin sign
            '\u{212b}' => out.push('\u{00e5}'), // Angstrom sign -> å
            '\u{017f}' => out.push('s'),        // long s
            '\u{00df}' | '\u{1e9e}' => out.push('\u{00df}'),
            _ => {
                for lc in c.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

fn compose_common_nfc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev: Option<char> = None;
    for c in s.chars() {
        if let Some(base) = prev
            && let Some(comp) = compose_pair(base, c)
        {
            prev = Some(comp);
            continue;
        }
        if let Some(p) = prev.replace(c) {
            out.push(p);
        }
    }
    if let Some(p) = prev {
        out.push(p);
    }
    out
}

fn compose_pair(base: char, comb: char) -> Option<char> {
    let ch = match (base, comb) {
        ('A', '\u{0300}') => '\u{00c0}',
        ('A', '\u{0301}') => '\u{00c1}',
        ('A', '\u{0302}') => '\u{00c2}',
        ('A', '\u{0303}') => '\u{00c3}',
        ('A', '\u{0308}') => '\u{00c4}',
        ('A', '\u{030a}') => '\u{00c5}',
        ('C', '\u{0327}') => '\u{00c7}',
        ('C', '\u{0301}') => '\u{0106}',
        ('E', '\u{0300}') => '\u{00c8}',
        ('E', '\u{0301}') => '\u{00c9}',
        ('E', '\u{0302}') => '\u{00ca}',
        ('E', '\u{0308}') => '\u{00cb}',
        ('I', '\u{0300}') => '\u{00cc}',
        ('I', '\u{0301}') => '\u{00cd}',
        ('I', '\u{0302}') => '\u{00ce}',
        ('I', '\u{0308}') => '\u{00cf}',
        ('N', '\u{0303}') => '\u{00d1}',
        ('O', '\u{0300}') => '\u{00d2}',
        ('O', '\u{0301}') => '\u{00d3}',
        ('O', '\u{0302}') => '\u{00d4}',
        ('O', '\u{0303}') => '\u{00d5}',
        ('O', '\u{0308}') => '\u{00d6}',
        ('U', '\u{0300}') => '\u{00d9}',
        ('U', '\u{0301}') => '\u{00da}',
        ('U', '\u{0302}') => '\u{00db}',
        ('U', '\u{0308}') => '\u{00dc}',
        ('Y', '\u{0301}') => '\u{00dd}',
        ('a', '\u{0300}') => '\u{00e0}',
        ('a', '\u{0301}') => '\u{00e1}',
        ('a', '\u{0302}') => '\u{00e2}',
        ('a', '\u{0303}') => '\u{00e3}',
        ('a', '\u{0308}') => '\u{00e4}',
        ('a', '\u{030a}') => '\u{00e5}',
        ('c', '\u{0327}') => '\u{00e7}',
        ('c', '\u{0301}') => '\u{0107}',
        ('e', '\u{0300}') => '\u{00e8}',
        ('e', '\u{0301}') => '\u{00e9}',
        ('e', '\u{0302}') => '\u{00ea}',
        ('e', '\u{0308}') => '\u{00eb}',
        ('i', '\u{0300}') => '\u{00ec}',
        ('i', '\u{0301}') => '\u{00ed}',
        ('i', '\u{0302}') => '\u{00ee}',
        ('i', '\u{0308}') => '\u{00ef}',
        ('n', '\u{0303}') => '\u{00f1}',
        ('o', '\u{0300}') => '\u{00f2}',
        ('o', '\u{0301}') => '\u{00f3}',
        ('o', '\u{0302}') => '\u{00f4}',
        ('o', '\u{0303}') => '\u{00f5}',
        ('o', '\u{0308}') => '\u{00f6}',
        ('u', '\u{0300}') => '\u{00f9}',
        ('u', '\u{0301}') => '\u{00fa}',
        ('u', '\u{0302}') => '\u{00fb}',
        ('u', '\u{0308}') => '\u{00fc}',
        ('y', '\u{0301}') => '\u{00fd}',
        ('y', '\u{0308}') => '\u{00ff}',
        _ => return None,
    };
    Some(ch)
}

pub(crate) struct MapReview {
    pub(crate) added: Vec<Rule>,
    pub(crate) refused: Vec<String>,
}

pub(crate) fn review_map(
    primary: &Map,
    branch: &Map,
    tracked: &[String],
    lane_name: &str,
    names: &ConfigNames,
    mut ignored: impl FnMut(&str) -> bool,
) -> MapReview {
    let mut review = MapReview {
        added: Vec::new(),
        refused: Vec::new(),
    };
    let mut by_pattern: BTreeMap<&str, &Rule> = BTreeMap::new();
    for rule in &branch.rules {
        by_pattern.insert(rule.pattern.as_str(), rule);
    }
    let mut known: BTreeSet<&str> = BTreeSet::new();
    let mut folded_rules: Vec<Rule> = Vec::new();
    let mut original: BTreeMap<String, &str> = BTreeMap::new();
    for rule in &primary.rules {
        known.insert(rule.pattern.as_str());
        match by_pattern.get(rule.pattern.as_str()) {
            None => review.refused.push(format!(
                "{MAP_FILE}:{}: the branch removes {} ({}): a lane's change to the map may only add patterns",
                rule.line,
                quote_ascii(&rule.pattern),
                rule.owner
            )),
            Some(got) if got.owner != rule.owner => review.refused.push(format!(
                "{MAP_FILE}:{}: the branch gives {} to {}, not {}: a lane's change to the map may only add patterns",
                got.line,
                quote_ascii(&rule.pattern),
                got.owner,
                rule.owner
            )),
            Some(_) => {}
        }
        let fp = fold(&rule.pattern);
        if let Ok(fr) = Rule::new(&fp, &rule.owner) {
            original.insert(fr.pattern.clone(), rule.pattern.as_str());
            folded_rules.push(fr);
        }
    }
    let folded_map = Map {
        rules: folded_rules,
    };
    for rule in &branch.rules {
        if known.contains(rule.pattern.as_str()) {
            continue;
        }
        let trimmed = rule.pattern.strip_suffix('/').unwrap_or(&rule.pattern);
        if rule.pattern.contains(['*', '?', '[', ']', '{', '}', '\\']) {
            review.refused.push(format!(
                "{MAP_FILE}:{}: {} has a wildcard: an added pattern is a literal path, or a literal folder ending in /",
                rule.line,
                quote_ascii(&rule.pattern)
            ));
            continue;
        }
        if trimmed.is_empty()
            || trimmed
                .split('/')
                .any(|e| e.is_empty() || e == "." || e == "..")
        {
            review.refused.push(format!(
                "{MAP_FILE}:{}: {} has an empty, . or .. element",
                rule.line,
                quote_ascii(&rule.pattern)
            ));
            continue;
        }
        let why = bad_name(&rule.pattern);
        if !why.is_empty() {
            review.refused.push(format!(
                "{MAP_FILE}:{}: {}: {why}",
                rule.line,
                quote_ascii(&rule.pattern)
            ));
            continue;
        }
        if let Some(tool) = names.of(&rule.pattern)
            && (lane_name != "checks" || (rule.owner != "checks" && rule.owner != ORCHESTRATOR))
        {
            review.refused.push(format!(
                "{MAP_FILE}:{}: {} is read by {tool}, so it changes what the checks do: only the orchestrator lane adds it, or the checks lane for itself or the orchestrator",
                rule.line,
                quote_ascii(&rule.pattern)
            ));
            continue;
        }
        let over = overlaps(
            &fold(trimmed),
            rule.pattern.ends_with('/'),
            &folded_map,
            &original,
            tracked,
        );
        if !over.is_empty() {
            review.refused.push(format!(
                "{MAP_FILE}:{}: {} folds onto, into or over {over}, which the primary map already owns: on a case-insensitive disk they are one path",
                rule.line,
                quote_ascii(&rule.pattern)
            ));
            continue;
        }
        if ignored(&rule.pattern) {
            review.refused.push(format!(
                "{MAP_FILE}:{}: {} is a path main's ignore rules ignore, such as a build folder: no lane owns it",
                rule.line,
                quote_ascii(&rule.pattern)
            ));
            continue;
        }
        review.added.push(rule.clone());
    }
    review
}

fn overlaps(
    fp: &str,
    folder: bool,
    folded_map: &Map,
    original: &BTreeMap<String, &str>,
    tracked: &[String],
) -> String {
    match folded_map.owner(fp) {
        Ok((_, rule)) => {
            if let Some(orig) = original.get(&rule.pattern) {
                return quote_ascii(orig);
            }
            return quote_ascii(&rule.pattern);
        }
        Err(LaneError::NoOwner(_)) => {}
        Err(_) => return "two patterns of the primary map".into(),
    }
    let prefix = format!("{fp}/");
    for rule in &folded_map.rules {
        if folder && rule.pattern.starts_with(&prefix) {
            if let Some(orig) = original.get(&rule.pattern) {
                return quote_ascii(orig);
            }
            return quote_ascii(&rule.pattern);
        }
    }
    for t in tracked {
        let ft = fold(t);
        if ft == fp || (folder && ft.starts_with(&prefix)) || fp.starts_with(&format!("{ft}/")) {
            return format!("the tracked {}", quote_ascii(t));
        }
    }
    String::new()
}
