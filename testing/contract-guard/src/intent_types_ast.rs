//! Pure `syn` attribute, type, import, and variant-name helpers for C1–C4 checks.

use std::collections::BTreeMap;

use syn::{Attribute, Expr, ExprLit, GenericArgument, Item, Lit, PathArguments, Type, UseTree};

pub(crate) fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        attr.parse_args::<syn::Ident>()
            .is_ok_and(|nested| nested == "test")
    })
}

pub(crate) fn has_serde_deny_unknown_fields(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("serde") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("deny_unknown_fields") {
                found = true;
            } else if meta.input.peek(syn::Token![=]) {
                let value = meta.value()?;
                let _ = value.parse::<Expr>()?;
            } else if meta.input.peek(syn::token::Paren) {
                let content;
                let _ = syn::parenthesized!(content in meta.input);
                let _ = content.parse::<syn::parse::Nothing>();
            }
            Ok(())
        });
        found
    })
}

pub(crate) fn is_option_type(ty: &Type) -> bool {
    let Type::Path(tp) = ty else {
        return false;
    };
    tp.path.segments.last().is_some_and(|seg| {
        seg.ident == "Option" && matches!(seg.arguments, PathArguments::AngleBracketed(_))
    })
}

pub(crate) fn has_skip_serializing_if_option_none(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("serde") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("skip_serializing_if") {
                let value = meta.value()?;
                let lit: syn::LitStr = value.parse()?;
                if lit.value() == "Option::is_none" {
                    found = true;
                }
            } else if meta.input.peek(syn::Token![=]) {
                let value = meta.value()?;
                let _ = value.parse::<Expr>()?;
            } else if meta.input.peek(syn::token::Paren) {
                let content;
                let _ = syn::parenthesized!(content in meta.input);
                let _ = content.parse::<syn::parse::Nothing>();
            }
            Ok(())
        });
        found
    })
}

pub(crate) fn last_type_ident(ty: &Type) -> Option<String> {
    let Type::Path(tp) = ty else {
        return None;
    };
    tp.path.segments.last().map(|seg| seg.ident.to_string())
}

pub(crate) fn canonical_type_path(ty: &Type) -> String {
    type_path_string(ty)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

pub(crate) fn type_path_string(ty: &Type) -> String {
    let Type::Path(tp) = ty else {
        return "<non-path>".to_owned();
    };
    tp.path
        .segments
        .iter()
        .map(|seg| {
            if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                let inner: Vec<String> = ab
                    .args
                    .iter()
                    .filter_map(|a| match a {
                        GenericArgument::Type(t) => Some(type_path_string(t)),
                        _ => None,
                    })
                    .collect();
                if inner.is_empty() {
                    seg.ident.to_string()
                } else {
                    format!("{}<{}>", seg.ident, inner.join(", "))
                }
            } else {
                seg.ident.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("::")
}

pub(crate) fn extract_str_lit(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => Some(s.value()),
        _ => None,
    }
}

/// Fast extraction of `use sw_intent_types::...;` items parsed through `syn`.
pub(crate) fn collect_intent_type_imports_fast(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if !text.contains("sw_intent_types") {
        return map;
    }
    let bytes = text.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = text[search..].find("use ") {
        let start = search + rel;
        let line_ok = start == 0 || matches!(bytes[start - 1], b'\n' | b' ' | b'\t' | b';');
        let Some(semi_rel) = text[start..].find(';') else {
            break;
        };
        let end = start + semi_rel + 1;
        search = end;
        if !line_ok {
            continue;
        }
        let stmt = &text[start..end];
        if !stmt.contains("sw_intent_types") {
            continue;
        }
        if let Ok(u) = syn::parse_str::<syn::ItemUse>(stmt) {
            collect_use_tree(&u.tree, Vec::new(), &mut map);
        }
    }
    map
}

/// Extracts and parses only `impl ... Verb for ... { ... }` items via `syn::ItemImpl`,
/// avoiding full-file parsing of unrelated handler bodies.
pub(crate) fn parse_verb_impl_items(text: &str) -> Vec<Item> {
    let mut items = Vec::new();
    let bytes = text.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = text[search..].find("impl") {
        let start = search + rel;
        let before_ok =
            start == 0 || matches!(bytes[start - 1], b'\n' | b' ' | b'\t' | b';' | b'{');
        let after_ok = bytes
            .get(start + 4)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'<');
        if !before_ok || !after_ok {
            search = start + 4;
            continue;
        }
        let Some(brace_rel) = text[start..].find('{') else {
            break;
        };
        let header = &text[start..start + brace_rel];
        if !header.contains("Verb") || !header.contains(" for ") {
            search = start + brace_rel;
            continue;
        }
        let open = start + brace_rel;
        let Some(close) = find_matching_brace(bytes, open) else {
            break;
        };
        let snippet = &text[start..=close];
        if snippet.contains("type Input")
            && let Ok(imp) = syn::parse_str::<syn::ItemImpl>(snippet)
        {
            items.push(Item::Impl(imp));
        }
        search = close + 1;
    }
    items
}

fn find_matching_brace(bytes: &[u8], open: usize) -> Option<usize> {
    let mut i = open;
    let mut depth = 0usize;
    let len = bytes.len();
    while i < len {
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut cdepth = 1usize;
            while i < len && cdepth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    cdepth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    cdepth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn collect_use_tree(tree: &UseTree, prefix: Vec<String>, map: &mut BTreeMap<String, String>) {
    match tree {
        UseTree::Path(p) => {
            let mut next = prefix;
            next.push(p.ident.to_string());
            collect_use_tree(&p.tree, next, map);
        }
        UseTree::Name(n) => {
            if prefix.first().map(String::as_str) == Some("sw_intent_types") {
                let rest = prefix.get(1..).unwrap_or(&[]).join("::");
                let full = if rest.is_empty() {
                    n.ident.to_string()
                } else {
                    format!("{rest}::{}", n.ident)
                };
                map.insert(n.ident.to_string(), full);
            }
        }
        UseTree::Rename(r) => {
            if prefix.first().map(String::as_str) == Some("sw_intent_types") {
                let rest = prefix.get(1..).unwrap_or(&[]).join("::");
                let full = if rest.is_empty() {
                    r.ident.to_string()
                } else {
                    format!("{rest}::{}", r.ident)
                };
                map.insert(r.rename.to_string(), full);
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree(item, prefix.clone(), map);
            }
        }
        UseTree::Glob(_) => {}
    }
}

pub(crate) fn resolve_intent_type(raw: &str, imports: &BTreeMap<String, String>) -> Option<String> {
    if let Some(rest) = raw.strip_prefix("sw_intent_types::") {
        return Some(rest.to_owned());
    }
    if let Some(full) = imports.get(raw) {
        return Some(full.clone());
    }
    if let Some((head, tail)) = raw.split_once("::")
        && let Some(full) = imports.get(head)
    {
        return Some(format!("{full}::{tail}"));
    }
    None
}

/// Extracts `VariantName = "capability.name.v1"` pairs declared via `sw_verb::variants!`.
pub(crate) fn collect_variant_names(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(idx) = text.find("variants!") else {
        return out;
    };
    let rest = &text[idx..];
    let Some(open) = rest.find('{') else {
        return out;
    };
    let mut depth = 0usize;
    let mut end = rest.len();
    for (i, ch) in rest[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    end = open + i;
                    break;
                }
            }
            _ => {}
        }
    }
    let body = &rest[open + 1..end];
    for chunk in body.split(';') {
        let Some((lhs, rhs)) = chunk.split_once('=') else {
            continue;
        };
        let Some(ident) = lhs.split_whitespace().last() else {
            continue;
        };
        let rhs = rhs.trim();
        if let Some(stripped) = rhs.strip_prefix('"')
            && let Some(end_q) = stripped.find('"')
        {
            out.insert(ident.to_owned(), stripped[..end_q].to_owned());
        }
    }
    out
}

pub(crate) fn resolve_verb_name(
    expr: &Expr,
    variants: &BTreeMap<String, String>,
    capabilities: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(lit) = extract_str_lit(expr) {
        return Some(lit);
    }
    let Expr::Path(ep) = expr else {
        return None;
    };
    // Match `<Start as Variant>::NAME`
    if let Some(qself) = &ep.qself
        && ep.path.segments.last().is_some_and(|s| s.ident == "NAME")
        && let Some(var_name) = last_type_ident(&qself.ty)
        && let Some(cap) = variants.get(&var_name)
    {
        return Some(cap.clone());
    }
    // Match `sw_intent_types::...::CAPABILITY`
    if ep
        .path
        .segments
        .last()
        .is_some_and(|s| s.ident == "CAPABILITY")
    {
        let segs: Vec<String> = ep
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if segs.len() >= 2 {
            let ty_name = &segs[segs.len() - 2];
            if let Some(cap) = capabilities.get(ty_name) {
                return Some(cap.clone());
            }
        }
    }
    // Match `Start::NAME`
    if ep.path.segments.len() == 2 && ep.path.segments[1].ident == "NAME" {
        let var_name = ep.path.segments[0].ident.to_string();
        if let Some(cap) = variants.get(&var_name) {
            return Some(cap.clone());
        }
    }
    None
}
