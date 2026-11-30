//! The public items a crate's own `macro_rules!` makes where it is invoked, read from the
//! tokens without expanding the macro. A transcriber line `pub const $name: Reason = ...` makes
//! one item for each name the invocation binds to `$name`, and `pub const ALL: &[Reason]` one
//! named item. A name is bound to `$name` when the matcher reads `$name:ident` followed by a
//! token, and the invocation has an identifier followed by that token at its top level, such
//! as `SW_X => "..."` for `$name:ident => $next:literal`. Each line says which macro made it.

use anyhow::Result;
use syn::buffer::Cursor;
use syn::parse::ParseStream;

/// One token, with groups opened and closed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Punct(char),
    Lit(String),
    Open(String),
    Close(String),
}

fn walk(mut c: Cursor<'_>, out: &mut Vec<Tok>) {
    while !c.eof() {
        if let Some((i, next)) = c.ident() {
            out.push(Tok::Ident(i.to_string()));
            c = next;
        } else if let Some((p, next)) = c.punct() {
            out.push(Tok::Punct(p.as_char()));
            c = next;
        } else if let Some((l, next)) = c.literal() {
            out.push(Tok::Lit(l.to_string()));
            c = next;
        } else if let Some((l, next)) = c.lifetime() {
            out.push(Tok::Ident(l.to_string()));
            c = next;
        } else if let Some((inside, delim, _, next)) = c.any_group() {
            let d = format!("{delim:?}");
            out.push(Tok::Open(d.clone()));
            walk(inside, out);
            out.push(Tok::Close(d));
            c = next;
        } else {
            break;
        }
    }
}

/// The macro's tokens, flat.
fn tokens(mac: &syn::Macro) -> Result<Vec<Tok>> {
    let parser = |input: ParseStream<'_>| {
        input.step(|cursor| {
            let mut out = Vec::new();
            walk(*cursor, &mut out);
            Ok((out, Cursor::empty()))
        })
    };
    Ok(mac.parse_body_with(parser)?)
}

/// One public item a macro's transcriber makes: its keyword, its name (a `$var` or a fixed
/// name) and what follows the name up to its value or body.
#[derive(Debug, Clone)]
pub(crate) struct Made {
    kind: String,
    var: Option<String>,
    name: String,
    tail: String,
    /// The token after `$var:ident` in the matcher, which ends a name in an invocation.
    follower: Option<Tok>,
}

/// The public items each arm of a `macro_rules!` makes.
pub(crate) fn templates(def: &syn::Macro) -> Result<Vec<Made>> {
    let toks = tokens(def)?;
    // Arms: a group, `=>`, a group, and an optional `;`, at the top level.
    let mut groups = Vec::new();
    let mut depth = 0;
    let mut start = 0;
    for (i, t) in toks.iter().enumerate() {
        match t {
            Tok::Open(_) => {
                if depth == 0 {
                    start = i + 1;
                }
                depth += 1;
            }
            Tok::Close(_) => {
                depth -= 1;
                if depth == 0 {
                    groups.push(toks[start..i].to_vec());
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for arm in groups.chunks(2) {
        let [matcher, transcriber] = arm else {
            continue;
        };
        let mut followers = Vec::new();
        for w in matcher.windows(5) {
            if let [
                Tok::Punct('$'),
                Tok::Ident(var),
                Tok::Punct(':'),
                Tok::Ident(frag),
                next,
            ] = w
                && frag == "ident"
            {
                followers.push((var.clone(), next.clone()));
            }
        }
        let mut i = 0;
        while i + 2 < transcriber.len() {
            let Tok::Ident(p) = &transcriber[i] else {
                i += 1;
                continue;
            };
            let Tok::Ident(kind) = &transcriber[i + 1] else {
                i += 1;
                continue;
            };
            let kinds = [
                "const", "static", "fn", "struct", "enum", "trait", "type", "union", "mod",
            ];
            if p != "pub" || !kinds.contains(&kind.as_str()) {
                i += 1;
                continue;
            }
            let (var, name, after) = match (&transcriber[i + 2], transcriber.get(i + 3)) {
                (Tok::Punct('$'), Some(Tok::Ident(v))) => (Some(v.clone()), format!("${v}"), i + 4),
                (Tok::Ident(n), _) => (None, n.clone(), i + 3),
                _ => {
                    i += 1;
                    continue;
                }
            };
            let mut tail = Vec::new();
            let mut depth = 0;
            for t in &transcriber[after..] {
                match t {
                    Tok::Punct('=' | ';') if depth == 0 => break,
                    Tok::Open(d) if depth == 0 && d == "Brace" => break,
                    Tok::Open(_) => depth += 1,
                    Tok::Close(_) => depth -= 1,
                    _ => {}
                }
                tail.push(t.clone());
            }
            let follower = var
                .as_ref()
                .and_then(|v| followers.iter().find(|(f, _)| f == v))
                .map(|(_, t)| t.clone());
            out.push(Made {
                kind: kind.clone(),
                var,
                name,
                tail: render(&tail),
                follower,
            });
            i = after;
        }
    }
    Ok(out)
}

/// The lines of the items an invocation of a macro with these templates makes in a module at
/// `path`, or none when it makes none this reading can name.
pub(crate) fn expand(
    path: &str,
    macro_name: &str,
    templates: &[Made],
    invocation: &syn::Macro,
    tail: &str,
) -> Result<Vec<String>> {
    let toks = tokens(invocation)?;
    let mut lines = Vec::new();
    for t in templates {
        let names: Vec<String> = match (&t.var, &t.follower) {
            (None, _) => vec![t.name.clone()],
            (Some(_), Some(follower)) => {
                let mut depth = 0;
                let mut found = Vec::new();
                for (i, tok) in toks.iter().enumerate() {
                    match tok {
                        Tok::Open(_) => depth += 1,
                        Tok::Close(_) => depth -= 1,
                        Tok::Ident(n) if depth == 0 && toks.get(i + 1) == Some(follower) => {
                            found.push(n.clone())
                        }
                        _ => {}
                    }
                }
                found
            }
            (Some(_), None) => Vec::new(),
        };
        for name in names {
            lines.push(format!(
                "{path}::{name}: {} {name}{}, made by {macro_name}!{tail}",
                t.kind, t.tail
            ));
        }
    }
    Ok(lines)
}

/// Tokens as Rust is written: no space inside a path, after `&` or around brackets.
fn render(toks: &[Tok]) -> String {
    let mut out = String::new();
    for t in toks {
        match t {
            Tok::Ident(s) | Tok::Lit(s) => {
                if out.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '"')
                    || (out.ends_with(':') && !out.ends_with("::"))
                    || out.ends_with(',')
                {
                    out.push(' ');
                }
                out.push_str(s);
            }
            Tok::Punct(c) => {
                if *c != ':' && out.ends_with(':') && !out.ends_with("::") {
                    out.push(' ');
                }
                out.push(*c);
            }
            Tok::Open(d) => {
                if out.ends_with(':') && !out.ends_with("::") {
                    out.push(' ');
                }
                out.push(match d.as_str() {
                    "Parenthesis" => '(',
                    "Bracket" => '[',
                    _ => '{',
                });
            }
            Tok::Close(d) => out.push(match d.as_str() {
                "Parenthesis" => ')',
                "Bracket" => ']',
                _ => '}',
            }),
        }
    }
    out
}
