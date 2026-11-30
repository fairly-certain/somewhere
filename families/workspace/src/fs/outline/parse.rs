use crate::fs::out::OutlineSymbol;

/// Maximum symbols returned per file to keep outlines compact.
const MAX_SYMBOLS_PER_FILE: usize = 80;
/// Maximum signature characters kept per symbol.
const MAX_SIGNATURE_CHARS: usize = 140;

pub(super) fn is_test_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.contains("/__tests__/")
        || lower.starts_with("__tests__/")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.rs")
}

pub(super) fn is_source_file(path: &str) -> bool {
    let Some((_, ext)) = path.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "ts" | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "rs"
            | "go"
            | "py"
            | "java"
            | "kt"
            | "kts"
            | "vue"
            | "svelte"
    )
}

#[derive(Clone, Copy)]
enum Lang {
    JsTs,
    Rust,
    Go,
    Python,
    Jvm,
}

fn detect_lang(path: &str) -> Lang {
    match path
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("rs") => Lang::Rust,
        Some("go") => Lang::Go,
        Some("py") => Lang::Python,
        Some("java" | "kt" | "kts") => Lang::Jvm,
        _ => Lang::JsTs,
    }
}

fn truncate_sig(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.chars().count() <= MAX_SIGNATURE_CHARS {
        return trimmed.to_owned();
    }
    let mut s: String = trimmed.chars().take(MAX_SIGNATURE_CHARS - 1).collect();
    s.push('…');
    s
}

fn ident_after<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    let rest = rest.trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// Counts net `{` minus `}` on a line (ignoring simple quoted strings and `//` comments).
fn brace_delta(line: &str) -> i32 {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut delta = 0i32;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'{' {
            delta += 1;
        } else if b == b'}' {
            delta -= 1;
        }
        i += 1;
    }
    delta
}

/// Finds the 1-based closing line of a brace-delimited block starting at `start_idx` (0-based),
/// or returns `start_idx + 1` when the declaration has no opening brace.
fn find_brace_end(lines: &[&str], start_idx: usize) -> u64 {
    let mut depth = 0i32;
    let mut opened = false;
    for (offset, line) in lines[start_idx..].iter().enumerate() {
        let d = brace_delta(line);
        if line.contains('{') {
            opened = true;
        }
        depth += d;
        if opened && depth <= 0 {
            return (start_idx + offset + 1) as u64;
        }
        // Single-line type alias / const without `{` ends on its own line (or first `;`).
        if !opened && offset >= 2 {
            break;
        }
    }
    (start_idx + 1) as u64
}

fn find_python_end(lines: &[&str], start_idx: usize) -> u64 {
    let base_indent = lines[start_idx]
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    let mut last = start_idx;
    for (offset, line) in lines[start_idx + 1..].iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        if indent <= base_indent {
            break;
        }
        last = start_idx + 1 + offset;
    }
    (last + 1) as u64
}

/// Extracts compact structural symbols (and optional imports) from source text.
pub(crate) fn extract_outline(
    path: &str,
    content: &str,
    include_imports: bool,
) -> (Vec<OutlineSymbol>, Vec<String>) {
    let lang = detect_lang(path);
    let lines: Vec<&str> = content.lines().collect();
    let mut symbols = Vec::new();
    let mut imports = Vec::new();
    let mut brace_depth = 0i32;
    let mut in_class = false;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        let indent = raw
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let depth_before = brace_depth;
        if depth_before == 0 {
            in_class = false;
        }
        brace_depth = (brace_depth + brace_delta(raw)).max(0);

        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
            || trimmed.starts_with('#')
        {
            continue;
        }

        if include_imports {
            let is_imp = match lang {
                Lang::JsTs => {
                    trimmed.starts_with("import ") || trimmed.starts_with("export * from")
                }
                Lang::Rust => trimmed.starts_with("use "),
                Lang::Go => trimmed.starts_with("import "),
                Lang::Python => trimmed.starts_with("import ") || trimmed.starts_with("from "),
                Lang::Jvm => trimmed.starts_with("import "),
            };
            if is_imp && imports.len() < 40 {
                imports.push(truncate_sig(trimmed));
            }
        }

        if symbols.len() >= MAX_SYMBOLS_PER_FILE {
            continue;
        }

        let matched: Option<(&'static str, String, bool)> = match lang {
            Lang::JsTs => {
                if depth_before == 0 {
                    let (exported, rest) = if let Some(r) = trimmed.strip_prefix("export default ")
                    {
                        (true, r)
                    } else if let Some(r) = trimmed.strip_prefix("export declare ") {
                        (true, r)
                    } else if let Some(r) = trimmed.strip_prefix("export ") {
                        (true, r)
                    } else {
                        (false, trimmed)
                    };
                    let rest = rest.strip_prefix("async ").unwrap_or(rest);
                    if let Some(name) =
                        ident_after(rest, "function ").or_else(|| ident_after(rest, "function* "))
                    {
                        Some(("function", name.to_owned(), exported))
                    } else if let Some(name) =
                        ident_after(rest, "class ").or_else(|| ident_after(rest, "abstract class "))
                    {
                        in_class = true;
                        Some(("class", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "interface ") {
                        Some(("interface", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "type ") {
                        Some(("type", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "enum ") {
                        Some(("enum", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "const ") {
                        // Capture exported consts, React components/hooks, and top-level arrow functions.
                        let interesting = exported
                            || rest.contains("=>")
                            || rest.contains("forwardRef")
                            || rest.contains("memo(")
                            || name.starts_with("use");
                        interesting.then(|| ("const", name.to_owned(), exported))
                    } else {
                        None
                    }
                } else if depth_before == 1 && in_class && indent >= 2 {
                    // Class methods inside top-level classes.
                    let rest = trimmed
                        .strip_prefix("public ")
                        .or_else(|| trimmed.strip_prefix("private "))
                        .or_else(|| trimmed.strip_prefix("protected "))
                        .unwrap_or(trimmed);
                    let rest = rest.strip_prefix("static ").unwrap_or(rest);
                    let rest = rest.strip_prefix("async ").unwrap_or(rest);
                    if let Some(paren) = rest.find('(') {
                        let head = rest[..paren].trim();
                        let valid = !head.is_empty()
                            && head
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
                            && !matches!(
                                head,
                                "if" | "for" | "while" | "switch" | "catch" | "return" | "new"
                            )
                            && trimmed.contains('{');
                        valid.then(|| ("method", head.to_owned(), !trimmed.starts_with("private ")))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            Lang::Rust => {
                if depth_before <= 1 {
                    let (exported, rest) = if let Some(r) = trimmed.strip_prefix("pub(crate) ") {
                        (true, r)
                    } else if let Some(r) = trimmed.strip_prefix("pub(super) ") {
                        (false, r)
                    } else if let Some(r) = trimmed.strip_prefix("pub ") {
                        (true, r)
                    } else {
                        (false, trimmed)
                    };
                    let rest = rest.strip_prefix("async ").unwrap_or(rest);
                    let rest = rest.strip_prefix("unsafe ").unwrap_or(rest);
                    if let Some(name) = ident_after(rest, "fn ") {
                        Some((
                            if depth_before == 0 { "fn" } else { "method" },
                            name.to_owned(),
                            exported,
                        ))
                    } else if let Some(name) = ident_after(rest, "struct ") {
                        Some(("struct", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "enum ") {
                        Some(("enum", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "trait ") {
                        Some(("trait", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "type ") {
                        Some(("type", name.to_owned(), exported))
                    } else if depth_before == 0 && rest.starts_with("impl") {
                        Some(("impl", truncate_sig(rest), false))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            Lang::Go => {
                if depth_before == 0 {
                    if let Some(rest) = trimmed.strip_prefix("func ") {
                        let name = if let Some(after_recv) = rest.strip_prefix('(') {
                            after_recv
                                .split_once(')')
                                .and_then(|(_, tail)| ident_after(tail.trim_start(), ""))
                                .unwrap_or("method")
                        } else {
                            ident_after(rest, "").unwrap_or("func")
                        };
                        let exported = name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
                        Some(("func", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(trimmed, "type ") {
                        let exported = name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
                        Some(("type", name.to_owned(), exported))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            Lang::Python => {
                if indent <= 4 {
                    let rest = trimmed.strip_prefix("async ").unwrap_or(trimmed);
                    if let Some(name) = ident_after(rest, "class ") {
                        Some(("class", name.to_owned(), !name.starts_with('_')))
                    } else if let Some(name) = ident_after(rest, "def ") {
                        let kind = if indent == 0 { "def" } else { "method" };
                        Some((kind, name.to_owned(), !name.starts_with('_')))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            Lang::Jvm => {
                if depth_before <= 1 {
                    let exported =
                        trimmed.starts_with("public ") || !trimmed.starts_with("private ");
                    let rest = trimmed
                        .trim_start_matches("public ")
                        .trim_start_matches("protected ")
                        .trim_start_matches("private ")
                        .trim_start_matches("final ")
                        .trim_start_matches("abstract ")
                        .trim_start_matches("sealed ")
                        .trim_start_matches("data ")
                        .trim_start_matches("static ");
                    if let Some(name) = ident_after(rest, "class ") {
                        Some(("class", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "interface ") {
                        Some(("interface", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "record ") {
                        Some(("record", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "enum ") {
                        Some(("enum", name.to_owned(), exported))
                    } else if let Some(name) = ident_after(rest, "fun ") {
                        Some(("fun", name.to_owned(), exported))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };

        if let Some((kind, name, exported)) = matched {
            let end_line = match lang {
                Lang::Python => find_python_end(&lines, idx),
                _ => find_brace_end(&lines, idx),
            };
            symbols.push(OutlineSymbol {
                kind: kind.to_owned(),
                name,
                line: (idx + 1) as u64,
                end_line,
                exported,
                signature: truncate_sig(trimmed),
            });
        }
    }

    (symbols, imports)
}
