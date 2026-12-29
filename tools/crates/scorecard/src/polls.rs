//! Counts wall-clock polls in Go test code, matching `tools/internal/scorecard/polls.go`.

use std::collections::BTreeMap;
use std::path::Path;

use crate::ScorecardError;

/// Dev-loop metric counting wall-clock polls in Go test code.
pub const METRIC_POLLS_GO: &str = "devloop.polls.go";

const WAIT_IMPORT_SUFFIXES: &[&str] = &["/internal/testutil/wait", "/pkg/testutil/wait"];
const WAIT_FUNCS: &[&str] = &["For", "ForEvery", "Until"];

/// Returns whether a repo-relative tracked file path is Go test code whose polls count.
pub fn poll_test_code(name: &str) -> bool {
    let in_go_root = name.starts_with("cli/")
        || name.starts_with("clients/")
        || name.starts_with("runtime/")
        || name.starts_with("tools/");
    if !in_go_root {
        return false;
    }
    if Path::new(name).extension().and_then(|e| e.to_str()) != Some("go") {
        return false;
    }
    let dir = Path::new(name)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    if dir.split('/').any(|seg| seg == "testdata") {
        return false;
    }
    name.ends_with("_test.go")
        || name.starts_with("cli/internal/gates/")
        || name.starts_with("tools/internal/gates/")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GoTokKind {
    Ident,
    Str,
    Punct,
}

#[derive(Debug, Clone)]
struct GoTok {
    kind: GoTokKind,
    text: String,
    line: usize,
}

fn lex_go(src: &[u8]) -> Result<Vec<GoTok>, ScorecardError> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < src.len() {
        let b = src[i];
        match b {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => {
                i += 1;
            }
            b'/' if src.get(i + 1).copied() == Some(b'/') => {
                while i < src.len() && src[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if src.get(i + 1).copied() == Some(b'*') => {
                i += 2;
                while i < src.len() {
                    if src[i] == b'\n' {
                        line += 1;
                        i += 1;
                    } else if src[i] == b'*' && src.get(i + 1).copied() == Some(b'/') {
                        i += 2;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'`' => {
                let start_line = line;
                i += 1;
                let start = i;
                while i < src.len() && src[i] != b'`' {
                    if src[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                if i >= src.len() {
                    return Err(ScorecardError::Message(
                        "unterminated raw string".to_owned(),
                    ));
                }
                let val = String::from_utf8_lossy(&src[start..i]).into_owned();
                i += 1;
                out.push(GoTok {
                    kind: GoTokKind::Str,
                    text: val,
                    line: start_line,
                });
            }
            b'"' => {
                let start_line = line;
                i += 1;
                let mut raw = Vec::new();
                while i < src.len() && src[i] != b'"' && src[i] != b'\n' {
                    if src[i] == b'\\' && i + 1 < src.len() {
                        raw.push(src[i]);
                        raw.push(src[i + 1]);
                        i += 2;
                    } else {
                        raw.push(src[i]);
                        i += 1;
                    }
                }
                if i >= src.len() || src[i] != b'"' {
                    return Err(ScorecardError::Message("unterminated string".to_owned()));
                }
                i += 1;
                let val = unescape_go_str(&raw);
                out.push(GoTok {
                    kind: GoTokKind::Str,
                    text: val,
                    line: start_line,
                });
            }
            b'\'' => {
                i += 1;
                while i < src.len() && src[i] != b'\'' && src[i] != b'\n' {
                    if src[i] == b'\\' && i + 1 < src.len() {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if i < src.len() && src[i] == b'\'' {
                    i += 1;
                }
            }
            b'(' | b')' | b'{' | b'}' | b'[' | b']' | b'.' | b',' | b';' => {
                out.push(GoTok {
                    kind: GoTokKind::Punct,
                    text: (b as char).to_string(),
                    line,
                });
                i += 1;
            }
            c if is_go_ident_start(c) => {
                let start = i;
                let start_line = line;
                i += 1;
                while i < src.len() && is_go_ident_cont(src[i]) {
                    i += 1;
                }
                out.push(GoTok {
                    kind: GoTokKind::Ident,
                    text: String::from_utf8_lossy(&src[start..i]).into_owned(),
                    line: start_line,
                });
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(out)
}

fn is_go_ident_start(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphabetic() || b >= 0x80
}

fn is_go_ident_cont(b: u8) -> bool {
    is_go_ident_start(b) || b.is_ascii_digit()
}

fn unescape_go_str(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            match raw[i + 1] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                other => out.push(other),
            }
            i += 2;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Imports {
    local: BTreeMap<String, String>,
    wait_imports: Vec<String>,
}

fn parse_imports(tokens: &[GoTok]) -> Imports {
    let mut local = BTreeMap::new();
    let mut wait_imports = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.kind == GoTokKind::Ident && tok.text == "import" {
            i += 1;
            if tokens
                .get(i)
                .is_some_and(|t| t.kind == GoTokKind::Punct && t.text == "(")
            {
                i += 1;
                while i < tokens.len()
                    && !(tokens[i].kind == GoTokKind::Punct && tokens[i].text == ")")
                {
                    if let Some((next_i, alias, path)) = parse_import_spec(tokens, i) {
                        record_import(&mut local, &mut wait_imports, alias, path);
                        i = next_i;
                    } else {
                        i += 1;
                    }
                }
            } else if let Some((next_i, alias, path)) = parse_import_spec(tokens, i) {
                record_import(&mut local, &mut wait_imports, alias, path);
                i = next_i;
                continue;
            }
        } else if tok.kind == GoTokKind::Ident
            && matches!(tok.text.as_str(), "func" | "type" | "var" | "const")
        {
            break;
        }
        i += 1;
    }
    Imports {
        local,
        wait_imports,
    }
}

fn parse_import_spec(tokens: &[GoTok], start: usize) -> Option<(usize, Option<String>, String)> {
    let tok = tokens.get(start)?;
    match tok.kind {
        GoTokKind::Str => Some((start + 1, None, tok.text.clone())),
        GoTokKind::Ident => {
            let path_tok = tokens.get(start + 1)?;
            if path_tok.kind == GoTokKind::Str {
                Some((start + 2, Some(tok.text.clone()), path_tok.text.clone()))
            } else {
                None
            }
        }
        GoTokKind::Punct if tok.text == "." => {
            let path_tok = tokens.get(start + 1)?;
            if path_tok.kind == GoTokKind::Str {
                Some((start + 2, Some(".".to_owned()), path_tok.text.clone()))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn record_import(
    local: &mut BTreeMap<String, String>,
    wait_imports: &mut Vec<String>,
    alias: Option<String>,
    imported: String,
) {
    let as_name =
        alias.unwrap_or_else(|| imported.rsplit('/').next().unwrap_or(&imported).to_owned());
    local.insert(imported.clone(), as_name);
    if WAIT_IMPORT_SUFFIXES
        .iter()
        .any(|suffix| imported.ends_with(suffix))
    {
        wait_imports.push(imported);
    }
}

fn is_call_of(imports: &Imports, imported: &str, names: &[&str], pkg: &str, sel: &str) -> bool {
    imports
        .local
        .get(imported)
        .is_some_and(|as_name| as_name == pkg && names.contains(&sel))
}

fn find_matching_paren(tokens: &[GoTok], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        if tok.kind == GoTokKind::Punct {
            match tok.text.as_str() {
                "(" => depth += 1,
                ")" => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(idx);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn split_call_args(tokens: &[GoTok], open_idx: usize, close_idx: usize) -> Vec<&[GoTok]> {
    let mut args = Vec::new();
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut start = open_idx + 1;
    for idx in (open_idx + 1)..close_idx {
        let tok = &tokens[idx];
        if tok.kind == GoTokKind::Punct {
            match tok.text.as_str() {
                "(" => paren += 1,
                ")" => paren = paren.saturating_sub(1),
                "{" => brace += 1,
                "}" => brace = brace.saturating_sub(1),
                "[" => bracket += 1,
                "]" => bracket = bracket.saturating_sub(1),
                "," if paren == 0 && brace == 0 && bracket == 0 => {
                    if start < idx {
                        args.push(&tokens[start..idx]);
                    }
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }
    if start < close_idx {
        args.push(&tokens[start..close_idx]);
    }
    args
}

fn is_func_lit(arg: &[GoTok]) -> bool {
    arg.first()
        .is_some_and(|t| t.kind == GoTokKind::Ident && t.text == "func")
        && arg
            .get(1)
            .is_some_and(|t| t.kind == GoTokKind::Punct && t.text == "(")
}

fn scan_calls(tokens: &[GoTok], imports: &Imports, clocks: &[&str], out: &mut Vec<usize>) {
    let mut i = 0;
    while i < tokens.len() {
        let prev_is_dot =
            i > 0 && tokens[i - 1].kind == GoTokKind::Punct && tokens[i - 1].text == ".";
        if !prev_is_dot
            && tokens[i].kind == GoTokKind::Ident
            && tokens
                .get(i + 1)
                .is_some_and(|t| t.kind == GoTokKind::Punct && t.text == ".")
            && let Some(sel_tok) = tokens.get(i + 2)
            && sel_tok.kind == GoTokKind::Ident
            && tokens
                .get(i + 3)
                .is_some_and(|t| t.kind == GoTokKind::Punct && t.text == "(")
        {
            let pkg = tokens[i].text.as_str();
            let sel = sel_tok.text.as_str();
            if is_call_of(imports, "testing/synctest", &["Test", "Run"], pkg, sel)
                && let Some(close_idx) = find_matching_paren(tokens, i + 3)
            {
                for arg in split_call_args(tokens, i + 3, close_idx) {
                    if !is_func_lit(arg) {
                        scan_calls(arg, imports, clocks, out);
                    }
                }
                i = close_idx + 1;
                continue;
            }
            let is_wait = imports
                .wait_imports
                .iter()
                .any(|imp| is_call_of(imports, imp, WAIT_FUNCS, pkg, sel));
            let is_clock = is_call_of(imports, "time", clocks, pkg, sel);
            if is_wait || is_clock {
                out.push(tokens[i].line);
            }
        }
        i += 1;
    }
}

/// Returns the 1-indexed line number of each wall-clock poll in Go source `src`.
pub fn go_polls(name: &str, src: &[u8]) -> Result<Vec<usize>, ScorecardError> {
    let tokens = lex_go(src)?;
    let imports = parse_imports(&tokens);
    let clocks: &[&str] = if name.ends_with("_test.go") {
        &["NewTicker", "Tick"]
    } else {
        &["NewTicker", "Tick", "Sleep"]
    };
    let mut lines = Vec::new();
    scan_calls(&tokens, &imports, clocks, &mut lines);
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_test_code_and_wait_import_across_split_go_roots() {
        for want_true in [
            "cli/pkg/a_test.go",
            "cli/internal/gates/g.go",
            "clients/cli/pkg/a_test.go",
            "runtime/pkg/a_test.go",
            "tools/pkg/a_test.go",
            "tools/internal/gates/g.go",
        ] {
            assert!(poll_test_code(want_true), "poll_test_code({want_true:?})");
        }
        for want_false in [
            "clients/cli/pkg/a.go",
            "runtime/pkg/a.go",
            "tools/testdata/a_test.go",
            "daemon/foo/a_test.go",
        ] {
            assert!(
                !poll_test_code(want_false),
                "poll_test_code({want_false:?})"
            );
        }

        for imp in [
            "github.com/fairly-certain/somewhere/cli/internal/testutil/wait",
            "github.com/fairly-certain/somewhere/clients/cli/internal/testutil/wait",
            "github.com/fairly-certain/somewhere/runtime/internal/testutil/wait",
            "github.com/fairly-certain/somewhere/tools/internal/testutil/wait",
        ] {
            let src = format!("package p\n\nimport w \"{imp}\"\n\nfunc f() {{ w.Until(nil) }}\n");
            let lines = go_polls("tools/pkg/a_test.go", src.as_bytes()).expect("go_polls");
            assert_eq!(lines, vec![5], "imp={imp}");
        }
    }

    #[test]
    fn skips_synctest_bubble_func_literal_but_counts_outer_args() {
        let src = br#"package p

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestBubble(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.NewTicker(time.Second)
	})
	synctest.Run(func() {
		time.Tick(time.Second)
	})
	time.NewTicker(time.Second)
	time.Sleep(time.Second)
}
"#;
        let lines = go_polls("tools/pkg/b_test.go", src).expect("go_polls");
        assert_eq!(lines, vec![16]);

        let gate_lines = go_polls("tools/internal/gates/b.go", src).expect("go_polls");
        assert_eq!(gate_lines, vec![16, 17]);
    }
}
