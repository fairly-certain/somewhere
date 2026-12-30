//! Small Markdown scanner for register tables, inline links, and slugs.

/// Longest slug a log entry's filename takes.
pub const MAX_SLUG: usize = 40;

fn has_scheme(dest: &str) -> bool {
    let bytes = dest.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for &b in rest {
        if b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-')) {
            return false;
        }
    }
    false
}

/// Returns the byte offset just after the closing backtick run for the code span starting at `i`.
pub(crate) fn code_span_end(s: &str, i: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let n = backtick_run(bytes, i);
    let mut j = i + n;
    while j < bytes.len() {
        if bytes[j] != b'`' {
            j += 1;
            continue;
        }
        let m = backtick_run(bytes, j);
        if m == n {
            return Some(j + m);
        }
        j += m;
    }
    None
}

fn backtick_run(bytes: &[u8], i: usize) -> usize {
    let mut n = 0;
    while i + n < bytes.len() && bytes[i + n] == b'`' {
        n += 1;
    }
    n
}

/// Calls `f` for each byte offset outside code spans and backslash escapes.
/// Returning `> 0` advances by that many bytes; `0` advances by one byte.
fn walk(s: &str, mut f: impl FnMut(usize) -> usize) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
        } else if bytes[i] == b'`' {
            if let Some(end) = code_span_end(s, i) {
                i = end;
            } else {
                i += backtick_run(bytes, i);
            }
        } else {
            let step = f(i);
            i += if step > 0 { step } else { 1 };
        }
    }
}

/// Splits a Markdown table row `| a | b |`, preserving escaped pipes and pipes inside code spans.
/// Returns `ok = false` when `join_row(cells) != line`.
pub(crate) fn split_row(line: &str) -> (Vec<String>, bool) {
    if !line.starts_with('|') || !line.ends_with('|') || line.len() < 2 {
        return (Vec::new(), false);
    }
    let bytes = line.as_bytes();
    let mut pipes = Vec::new();
    walk(line, |i| {
        if bytes[i] == b'|' {
            pipes.push(i);
        }
        0
    });
    if pipes.len() < 2 || pipes[0] != 0 || pipes[pipes.len() - 1] != line.len() - 1 {
        return (Vec::new(), false);
    }
    let mut cells = Vec::with_capacity(pipes.len() - 1);
    for pair in pipes.windows(2) {
        let raw = &line[pair[0] + 1..pair[1]];
        if raw.len() < 2 || !raw.starts_with(' ') || !raw.ends_with(' ') {
            return (Vec::new(), false);
        }
        cells.push(raw[1..raw.len() - 1].to_owned());
    }
    let ok = join_row(&cells) == line;
    (cells, ok)
}

/// Joins table cells into `| a | b |`.
pub(crate) fn join_row(cells: &[String]) -> String {
    format!("| {} |", cells.join(" | "))
}

/// Reports whether `text` contains an unescaped `|` outside a code span.
pub(crate) fn bare_pipe(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut bare = false;
    walk(text, |i| {
        if bytes[i] == b'|' {
            bare = true;
        }
        0
    });
    bare
}

/// Reports the first link outside a code span that the `../` rule cannot rewrite.
pub(crate) fn unsafe_link(text: &str) -> Option<String> {
    let mut found: Option<String> = None;
    walk(text, |i| {
        if found.is_some() {
            return 0;
        }
        let rest = &text[i..];
        let is_href = rest
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("href="));
        if rest.starts_with("](<") || rest.starts_with("](#") || is_href {
            let mut end = rest.find([')', '\n']).unwrap_or_else(|| rest.len().min(60));
            if end > 60 {
                end = 60;
            }
            let inclusive_end = if end < rest.len() {
                let ch = rest[end..].chars().next().map_or(1, char::len_utf8);
                (end + ch).min(rest.len())
            } else {
                rest.len()
            };
            found = Some(format!("{:?}", &rest[..inclusive_end]));
        }
        0
    });
    found
}

fn is_relative(dest: &str) -> bool {
    !dest.is_empty() && !has_scheme(dest) && !dest.starts_with('/') && !dest.starts_with('#')
}

/// Rewrites every relative inline link/image and line-leading reference definition outside code spans.
pub(crate) fn rewrite_links(s: &str, to: impl Fn(&str) -> String) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut copied = 0;
    walk(s, |i| {
        if bytes[i] == b']' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            let start = i + 2;
            let end = destination_end(s, start);
            if end > start {
                let dest = &s[start..end];
                if is_relative(dest) {
                    out.push_str(&s[copied..start]);
                    out.push_str(&to(dest));
                    copied = end;
                }
                return end - i;
            }
        } else if bytes[i] == b'['
            && (i == 0 || bytes[i - 1] == b'\n')
            && let Some(start) = definition(s, i)
        {
            let mut end = start;
            while end < bytes.len() && bytes[end] != b' ' && bytes[end] != b'\n' {
                end += 1;
            }
            let dest = &s[start..end];
            if is_relative(dest) {
                out.push_str(&s[copied..start]);
                out.push_str(&to(dest));
                copied = end;
            }
            return end - i;
        }
        0
    });
    out.push_str(&s[copied..]);
    out
}

fn destination_end(s: &str, start: usize) -> usize {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'<' if i == start => return start,
            b'\\' => i += 1,
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return i;
                }
                depth -= 1;
            }
            b' ' | b'\n' => return i,
            _ => {}
        }
        i += 1;
    }
    start
}

fn definition(s: &str, i: usize) -> Option<usize> {
    let rest = &s[i..];
    let line = match rest.find('\n') {
        Some(nl) => &rest[..nl],
        None => rest,
    };
    let label_end = line.find("]: ")?;
    if label_end < 2 || line[1..label_end].contains(['[', ']']) {
        return None;
    }
    let mut start = label_end + 3;
    let bytes = line.as_bytes();
    while start < bytes.len() && bytes[start] == b' ' {
        start += 1;
    }
    (start < bytes.len()).then_some(i + start)
}

/// Rewrites an index link destination for an entry file one directory deeper.
pub(crate) fn to_entry(dest: &str) -> String {
    format!("../{dest}")
}

/// Rewrites an entry/template link destination back to the index beside `folder`.
pub(crate) fn to_index(folder: &str, dest: &str) -> String {
    if let Some(rest) = dest.strip_prefix("../") {
        rest.to_owned()
    } else {
        format!("{folder}/{dest}")
    }
}

/// Converts `text` to a lower-case hyphenated slug matching `tools/internal/register/markdown.go`.
pub(crate) fn slug(text: &str, limit: usize) -> String {
    let lowered = text.to_lowercase().replace(['\'', '\u{2019}'], "");
    let mut s = String::with_capacity(lowered.len());
    let mut pending_dash = false;
    for ch in lowered.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            if pending_dash && !s.is_empty() {
                s.push('-');
            }
            s.push(ch);
            pending_dash = false;
        } else {
            pending_dash = true;
        }
    }
    if limit > 0 && s.len() > limit {
        s.truncate(limit);
        if let Some(cut) = s.rfind('-')
            && cut > limit * 2 / 3
        {
            s.truncate(cut);
        }
        s = s.trim_end_matches('-').to_owned();
    }
    if s.is_empty() { "entry".into() } else { s }
}
