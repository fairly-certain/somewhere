//! Zero-dependency build-time `#[derive(Wire)]` proc macro for `sw-guest-protocol`.
//!
//! Keeps `sw-guest-protocol` free of `serde` and any external runtime dependencies so
//! `sw-guestd` stays a minimal static musl binary while eliminating repetitive `impl Wire`
//! boilerplate.
//!
//! Supported attributes:
//! - Struct: `#[wire(context = "...", deny_unknown)]`
//! - Field:  `#[wire(rename = "...")]`, `#[wire(default)]`, `#[wire(default = "expr")]`,
//!   `#[wire(u32)]`, `#[wire(skip_empty)]`
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests exercise derive macro internals"
    )
)]

extern crate proc_macro;

use proc_macro::{Delimiter, Group, Literal, TokenStream, TokenTree};
use std::fmt::Write as _;

#[proc_macro_derive(Wire, attributes(wire))]
pub fn derive_wire(input: TokenStream) -> TokenStream {
    match expand(input) {
        Ok(code) => code.parse().unwrap_or_else(|e| {
            compile_error(&format!(
                "sw-guest-protocol-derive generated invalid code: {e}"
            ))
        }),
        Err(msg) => compile_error(&msg),
    }
}

fn compile_error(msg: &str) -> TokenStream {
    let escaped = format!("{msg:?}");
    format!("::core::compile_error!({escaped});")
        .parse()
        .expect("compile_error macro syntax is valid")
}

struct StructAttrs {
    context: Option<String>,
    deny_unknown: bool,
}

struct FieldAttrs {
    rename: Option<String>,
    default_expr: Option<String>,
    has_default: bool,
    force_u32: bool,
    skip_empty: bool,
}

struct FieldSpec {
    ident: String,
    wire_name: String,
    ty: String,
    attrs: FieldAttrs,
}

fn expand(input: TokenStream) -> Result<String, String> {
    let tokens: Vec<TokenTree> = input.into_iter().collect();
    let mut i = 0;

    let mut struct_attrs = StructAttrs {
        context: None,
        deny_unknown: false,
    };

    // Parse attributes before `struct`.
    while i < tokens.len() {
        if is_punct(&tokens[i], '#')
            && let Some(TokenTree::Group(g)) = tokens.get(i + 1)
            && g.delimiter() == Delimiter::Bracket
        {
            parse_struct_attr(g, &mut struct_attrs)?;
            i += 2;
            continue;
        }
        break;
    }

    // Skip visibility (`pub`, `pub(...)`).
    i = skip_vis(&tokens, i);

    match tokens.get(i) {
        Some(TokenTree::Ident(id)) if id.to_string() == "struct" => i += 1,
        _ => return Err("#[derive(Wire)] only supports named structs".to_owned()),
    }

    let struct_name = match tokens.get(i) {
        Some(TokenTree::Ident(id)) => {
            i += 1;
            id.to_string()
        }
        _ => return Err("expected struct name".to_owned()),
    };

    // Refuse generic structs to keep generated code clean.
    if let Some(t) = tokens.get(i)
        && is_punct(t, '<')
    {
        return Err("#[derive(Wire)] does not support generic structs".to_owned());
    }

    let body = match tokens.get(i) {
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => g,
        _ => return Err("#[derive(Wire)] requires a braced struct".to_owned()),
    };

    let context = struct_attrs.context.unwrap_or_else(|| struct_name.clone());
    let fields = parse_fields(body)?;

    let mut encode_body = String::from("let mut o = crate::jsonw::ObjectWriter::new();\n");
    let mut decode_body = format!(
        "let mut m = crate::jsonw::Members::new(value, {context:?})?;\nlet out = Self {{\n"
    );

    for f in &fields {
        emit_encode(&mut encode_body, f)?;
        emit_decode(&mut decode_body, f)?;
    }

    encode_body.push_str("o.finish()");
    decode_body.push_str("};\n");
    if struct_attrs.deny_unknown {
        decode_body.push_str("m.deny_unknown()?;\n");
    }
    decode_body.push_str("Ok(out)");

    Ok(format!(
        "impl crate::wire::Wire for {struct_name} {{\n\
             fn encode(&self) -> ::std::vec::Vec<u8> {{\n{encode_body}\n}}\n\
             fn decode(value: crate::json::Value) -> ::core::result::Result<Self, crate::jsonw::DecodeError> {{\n{decode_body}\n}}\n\
         }}\n"
    ))
}

fn emit_encode(out: &mut String, f: &FieldSpec) -> Result<(), String> {
    let name = &f.ident;
    let key = format!("{:?}", f.wire_name);
    let ty = compact_type(&f.ty);

    match ty.as_str() {
        "String" => {
            let _ = writeln!(out, "o.str({key}, &self.{name});");
        }
        "bool" => {
            let _ = writeln!(out, "o.bool({key}, self.{name});");
        }
        "u64" => {
            let _ = writeln!(out, "o.u64({key}, self.{name});");
        }
        "u32" => {
            let _ = writeln!(out, "o.u64({key}, u64::from(self.{name}));");
        }
        "i64" => {
            let _ = writeln!(out, "o.i64({key}, self.{name});");
        }
        "Vec<String>" => {
            if f.attrs.skip_empty {
                let _ = writeln!(
                    out,
                    "if !self.{name}.is_empty() {{ o.strs({key}, &self.{name}); }}"
                );
            } else {
                let _ = writeln!(out, "o.strs({key}, &self.{name});");
            }
        }
        "BTreeMap<String,String>" => {
            if f.attrs.skip_empty {
                let _ = writeln!(
                    out,
                    "if !self.{name}.is_empty() {{ o.map({key}, &self.{name}); }}"
                );
            } else {
                let _ = writeln!(out, "o.map({key}, &self.{name});");
            }
        }
        "Option<String>" => {
            let _ = writeln!(out, "o.opt_str({key}, self.{name}.as_deref());");
        }
        "Option<u64>" => {
            let _ = writeln!(out, "o.opt_u64({key}, self.{name});");
        }
        "Option<u32>" => {
            let _ = writeln!(out, "o.opt_u64({key}, self.{name}.map(u64::from));");
        }
        "Option<i64>" => {
            let _ = writeln!(out, "if let Some(v) = self.{name} {{ o.i64({key}, v); }}");
        }
        "Option<bool>" => {
            let _ = writeln!(out, "if let Some(v) = self.{name} {{ o.bool({key}, v); }}");
        }
        "Option<Vec<String>>" => {
            let _ = writeln!(out, "if let Some(v) = &self.{name} {{ o.strs({key}, v); }}");
        }
        other => {
            if let Some(inner) = strip_generic(other, "Option") {
                let _ = writeln!(
                    out,
                    "if let Some(v) = &self.{name} {{ o.raw({key}, &crate::wire::Wire::encode(v)); }}"
                );
                let _ = inner;
            } else if let Some(inner) = strip_generic(other, "Vec") {
                let _ = writeln!(
                    out,
                    "o.raw({key}, &crate::jsonw::array(&self.{name}, <{inner} as crate::wire::Wire>::encode));"
                );
            } else {
                let _ = writeln!(
                    out,
                    "o.raw({key}, &crate::wire::Wire::encode(&self.{name}));"
                );
            }
        }
    }
    Ok(())
}

fn emit_decode(out: &mut String, f: &FieldSpec) -> Result<(), String> {
    let name = &f.ident;
    let key = format!("{:?}", f.wire_name);
    let ty = compact_type(&f.ty);

    let expr = match ty.as_str() {
        "String" => {
            if let Some(def) = &f.attrs.default_expr {
                format!("m.str({key})?.unwrap_or_else(|| {def})")
            } else {
                format!("m.string({key})?")
            }
        }
        "bool" => {
            if let Some(def) = &f.attrs.default_expr {
                format!("m.bool({key})?.unwrap_or({def})")
            } else {
                format!("m.flag({key})?")
            }
        }
        "u64" => {
            let def = f.attrs.default_expr.as_deref().unwrap_or("0");
            format!("m.u64({key})?.unwrap_or({def})")
        }
        "u32" => {
            let def = f.attrs.default_expr.as_deref().unwrap_or("0");
            format!("crate::wire::u32_field(&mut m, {key})?.unwrap_or({def})")
        }
        "i64" => {
            let def = f.attrs.default_expr.as_deref().unwrap_or("0");
            format!("m.i64({key})?.unwrap_or({def})")
        }
        "Vec<String>" => format!("m.strs({key})?.unwrap_or_default()"),
        "BTreeMap<String,String>" => format!("m.map({key})?"),
        "Option<String>" => format!("m.str({key})?"),
        "Option<u64>" => format!("m.u64({key})?"),
        "Option<u32>" => format!("crate::wire::u32_field(&mut m, {key})?"),
        "Option<i64>" => format!("m.i64({key})?"),
        "Option<bool>" => format!("m.bool({key})?"),
        "Option<Vec<String>>" => format!("m.strs({key})?"),
        other => {
            if let Some(inner) = strip_generic(other, "Option") {
                format!("m.take({key}).map(<{inner} as crate::wire::Wire>::decode).transpose()?")
            } else if let Some(inner) = strip_generic(other, "Vec") {
                format!(
                    "crate::wire::each(m.array({key})?, <{inner} as crate::wire::Wire>::decode)?"
                )
            } else if f.attrs.force_u32 {
                let def = f.attrs.default_expr.as_deref().unwrap_or("0");
                format!("crate::wire::u32_field(&mut m, {key})?.unwrap_or({def})")
            } else if f.attrs.has_default {
                format!(
                    "m.take({key}).map(<{other} as crate::wire::Wire>::decode).transpose()?.unwrap_or_default()"
                )
            } else {
                format!(
                    "<{other} as crate::wire::Wire>::decode(m.take({key}).unwrap_or(crate::json::Value::Null))?"
                )
            }
        }
    };
    let _ = writeln!(out, "{name}: {expr},");
    Ok(())
}

fn parse_fields(body: &Group) -> Result<Vec<FieldSpec>, String> {
    let tokens: Vec<TokenTree> = body.stream().into_iter().collect();
    let mut fields = Vec::new();
    let mut i = 0;

    while i < tokens.len() {
        let mut attrs = FieldAttrs {
            rename: None,
            default_expr: None,
            has_default: false,
            force_u32: false,
            skip_empty: false,
        };
        while i < tokens.len() && is_punct(&tokens[i], '#') {
            if let Some(TokenTree::Group(g)) = tokens.get(i + 1)
                && g.delimiter() == Delimiter::Bracket
            {
                parse_field_attr(g, &mut attrs)?;
                i += 2;
                continue;
            }
            return Err("malformed field attribute".to_owned());
        }
        if i >= tokens.len() {
            break;
        }
        i = skip_vis(&tokens, i);
        let ident = match tokens.get(i) {
            Some(TokenTree::Ident(id)) => {
                i += 1;
                id.to_string()
            }
            Some(other) => return Err(format!("expected field name, got `{other}`")),
            None => break,
        };
        match tokens.get(i) {
            Some(t) if is_punct(t, ':') => i += 1,
            _ => return Err(format!("expected `:` after field `{ident}`")),
        }
        let mut ty_tokens = Vec::new();
        let mut depth = 0usize;
        while i < tokens.len() {
            let t = &tokens[i];
            if is_punct(t, '<') {
                depth += 1;
            } else if is_punct(t, '>') {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && is_punct(t, ',') {
                i += 1;
                break;
            }
            ty_tokens.push(t.to_string());
            i += 1;
        }
        let wire_name = attrs.rename.clone().unwrap_or_else(|| ident.clone());
        fields.push(FieldSpec {
            ident,
            wire_name,
            ty: ty_tokens.join(""),
            attrs,
        });
    }
    Ok(fields)
}

fn parse_struct_attr(bracket: &Group, out: &mut StructAttrs) -> Result<(), String> {
    let Some(args) = wire_attr_args(bracket) else {
        return Ok(());
    };
    let mut i = 0;
    while i < args.len() {
        let key = match args.get(i) {
            Some(TokenTree::Ident(id)) => {
                i += 1;
                id.to_string()
            }
            Some(other) => return Err(format!("unexpected token in #[wire(...)]: `{other}`")),
            None => break,
        };
        match key.as_str() {
            "deny_unknown" => out.deny_unknown = true,
            "context" => {
                i = expect_eq(&args, i, "context")?;
                out.context = Some(expect_string(&args, &mut i, "context")?);
            }
            other => return Err(format!("unknown #[wire(...)] struct attribute `{other}`")),
        }
        if let Some(t) = args.get(i)
            && is_punct(t, ',')
        {
            i += 1;
        }
    }
    Ok(())
}

fn parse_field_attr(bracket: &Group, out: &mut FieldAttrs) -> Result<(), String> {
    let Some(args) = wire_attr_args(bracket) else {
        return Ok(());
    };
    let mut i = 0;
    while i < args.len() {
        let key = match args.get(i) {
            Some(TokenTree::Ident(id)) => {
                i += 1;
                id.to_string()
            }
            Some(other) => {
                return Err(format!("unexpected token in field #[wire(...)]: `{other}`"));
            }
            None => break,
        };
        match key.as_str() {
            "u32" => out.force_u32 = true,
            "skip_empty" => out.skip_empty = true,
            "default" => {
                out.has_default = true;
                if args.get(i).is_some_and(|t| is_punct(t, '=')) {
                    i += 1;
                    out.default_expr = Some(expect_string(&args, &mut i, "default")?);
                }
            }
            "rename" => {
                i = expect_eq(&args, i, "rename")?;
                out.rename = Some(expect_string(&args, &mut i, "rename")?);
            }
            other => return Err(format!("unknown #[wire(...)] field attribute `{other}`")),
        }
        if let Some(t) = args.get(i)
            && is_punct(t, ',')
        {
            i += 1;
        }
    }
    Ok(())
}

fn wire_attr_args(bracket: &Group) -> Option<Vec<TokenTree>> {
    let tokens: Vec<TokenTree> = bracket.stream().into_iter().collect();
    let Some(TokenTree::Ident(id)) = tokens.first() else {
        return None;
    };
    if id.to_string() != "wire" {
        return None;
    }
    match tokens.get(1) {
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
            Some(g.stream().into_iter().collect())
        }
        _ => None,
    }
}

fn expect_eq(tokens: &[TokenTree], i: usize, key: &str) -> Result<usize, String> {
    if tokens.get(i).is_some_and(|t| is_punct(t, '=')) {
        Ok(i + 1)
    } else {
        Err(format!("expected `=` after `{key}`"))
    }
}

fn expect_string(tokens: &[TokenTree], i: &mut usize, key: &str) -> Result<String, String> {
    let Some(TokenTree::Literal(lit)) = tokens.get(*i) else {
        return Err(format!("expected string literal for `{key}`"));
    };
    *i += 1;
    unescape_string_literal(lit)
}

fn unescape_string_literal(lit: &Literal) -> Result<String, String> {
    let s = lit.to_string();
    if let Some(rest) = s.strip_prefix("r#\"")
        && let Some(inner) = rest.strip_suffix("\"#")
    {
        return Ok(inner.to_owned());
    }
    if let Some(rest) = s.strip_prefix("r\"")
        && let Some(inner) = rest.strip_suffix('"')
    {
        return Ok(inner.to_owned());
    }
    let Some(inner) = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')) else {
        return Err(format!("expected string literal, got {s}"));
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return Err(format!("trailing backslash in {s}")),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn skip_vis(tokens: &[TokenTree], mut i: usize) -> usize {
    if let Some(TokenTree::Ident(id)) = tokens.get(i)
        && id.to_string() == "pub"
    {
        i += 1;
        if let Some(TokenTree::Group(g)) = tokens.get(i)
            && g.delimiter() == Delimiter::Parenthesis
        {
            i += 1;
        }
    }
    i
}

fn is_punct(token: &TokenTree, ch: char) -> bool {
    matches!(token, TokenTree::Punct(p) if p.as_char() == ch)
}

fn compact_type(ty: &str) -> String {
    ty.chars().filter(|c| !c.is_whitespace()).collect()
}

fn strip_generic<'a>(ty: &'a str, wrapper: &str) -> Option<&'a str> {
    let prefix = format!("{wrapper}<");
    ty.strip_prefix(&prefix)?.strip_suffix('>')
}
