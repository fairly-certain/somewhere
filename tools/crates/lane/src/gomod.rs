//! Shared `go.mod` directive checks for `sw-lane`.

use std::path::Path;

use crate::gitsafe::git_run;

/// Modules outside this one that the check tools build from.
pub const CHECK_TOOL_MODULES: &[&str] = &[
    "github.com/BurntSushi/toml",
    "golang.org/x/sys",
    "golang.org/x/text",
];

fn judge_module(line: &str) -> bool {
    let module = line.split_once(' ').map_or(line, |(m, _)| m);
    CHECK_TOOL_MODULES.contains(&module)
}

pub(crate) fn go_mod_directives(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut block = String::new();
    for raw in text.split('\n') {
        let without_comment = match raw.find("//") {
            Some(idx) => &raw[..idx],
            None => raw,
        };
        let line = without_comment
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if line.is_empty() {
            continue;
        }
        if !block.is_empty() && line == ")" {
            block.clear();
            continue;
        }
        if !block.is_empty() {
            if block != "require" || judge_module(&line) {
                out.push(format!("{block} {line}"));
            }
            continue;
        }
        let (keyword, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        if rest == "(" {
            block = keyword.to_owned();
            continue;
        }
        if keyword != "require" || judge_module(rest) {
            out.push(format!("{keyword} {rest}"));
        }
    }
    out.sort();
    out
}

pub(crate) fn go_mod_change(before: &str, after: &str) -> String {
    let a = go_mod_directives(before);
    let b = go_mod_directives(after);
    let mut kinds: Vec<String> = Vec::new();
    for side in [&a, &b] {
        for directive in side {
            if a.contains(directive) && b.contains(directive) {
                continue;
            }
            let (raw_kw, rest) = directive
                .split_once(' ')
                .unwrap_or((directive.as_str(), ""));
            let kind = if raw_kw == "require" {
                let module = rest.split_once(' ').map_or(rest, |(m, _)| m);
                format!("require of {module}, which the check tools build from")
            } else {
                raw_kw.to_owned()
            };
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
    }
    kinds.sort();
    if kinds.is_empty() {
        return String::new();
    }
    format!(
        "changes {}: a lane changes only the requirements the check tools do not build from",
        kinds.join("; ")
    )
}

pub(crate) fn shared_go_mod(dir: &Path, path: &str, old_rev: &str, new_rev: &str) -> String {
    let before = git_run(dir, &["show", &format!("{old_rev}:{path}")]).unwrap_or_default();
    let after = git_run(dir, &["show", &format!("{new_rev}:{path}")]).unwrap_or_default();
    go_mod_change(&before, &after)
}
