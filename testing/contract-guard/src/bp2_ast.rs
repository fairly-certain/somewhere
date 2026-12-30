//! Bundle Protocol 2 AST and source-scanning helpers for `sw-contract-guard` rules P1, P3, P4, P5.

use std::collections::BTreeSet;
use std::path::Path;

use syn::{
    Block, Expr, File, ImplItem, Item, ItemConst, ItemEnum, ItemFn, ItemMod, ItemStruct, Lit, Stmt,
    TraitItem,
};
use walkdir::WalkDir;

use crate::GuardError;

fn read_text(path: &Path) -> Result<String, GuardError> {
    std::fs::read_to_string(path).map_err(|source| GuardError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn parse_rust(path: &Path) -> Result<File, GuardError> {
    let text = read_text(path)?;
    syn::parse_file(&text).map_err(|e| GuardError::YamlParse(format!("{}: {e}", path.display())))
}

fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("test") {
                found = true;
            }
            Ok(())
        });
        found
    })
}

/// Extracts `#[serde(rename = "...")]` wire method names from `enum Method` in `method.rs`.
pub(crate) fn extract_method_enum_names(path: &Path) -> Result<BTreeSet<String>, GuardError> {
    let file = parse_rust(path)?;
    let mut out = BTreeSet::new();
    for item in file.items {
        let Item::Enum(ItemEnum {
            ident, variants, ..
        }) = item
        else {
            continue;
        };
        if ident != "Method" {
            continue;
        }
        for variant in variants {
            let mut rename = None;
            for attr in &variant.attrs {
                if !attr.path().is_ident("serde") {
                    continue;
                }
                let _ = attr.parse_nested_meta(|meta| {
                    if meta.path.is_ident("rename") {
                        let lit: syn::LitStr = meta.value()?.parse()?;
                        rename = Some(lit.value());
                    }
                    Ok(())
                });
            }
            if let Some(name) = rename {
                out.insert(name);
            }
        }
    }
    Ok(out)
}

/// Field names extracted from `struct Detail` and `struct ProviderDetail`.
pub(crate) struct DetailFields {
    pub(crate) detail: Option<BTreeSet<String>>,
    pub(crate) provider_detail: Option<BTreeSet<String>>,
}

/// Extracts field names of `struct Detail` and `struct ProviderDetail` from `frame.rs`.
pub(crate) fn extract_detail_fields(path: &Path) -> Result<DetailFields, GuardError> {
    let file = parse_rust(path)?;
    let mut detail = None;
    let mut provider_detail = None;
    for item in file.items {
        let Item::Struct(ItemStruct { ident, fields, .. }) = item else {
            continue;
        };
        let names: BTreeSet<String> = fields
            .iter()
            .filter_map(|f| f.ident.as_ref().map(ToString::to_string))
            .collect();
        if ident == "Detail" {
            detail = Some(names);
        } else if ident == "ProviderDetail" {
            provider_detail = Some(names);
        }
    }
    Ok(DetailFields {
        detail,
        provider_detail,
    })
}

/// Extracts all `SW_*` identifier names listed in `pub const ALL: &[Reason] = &[...]` inside `mod reason`.
pub(crate) fn extract_reason_all(path: &Path) -> Result<BTreeSet<String>, GuardError> {
    let file = parse_rust(path)?;
    let mut out = BTreeSet::new();
    for item in file.items {
        let Item::Mod(ItemMod {
            ident,
            content: Some((_, items)),
            ..
        }) = item
        else {
            continue;
        };
        if ident != "reason" {
            continue;
        }
        for inner in items {
            let Item::Const(ItemConst { ident, expr, .. }) = inner else {
                continue;
            };
            if ident != "ALL" {
                continue;
            }
            collect_sw_from_expr(&expr, &mut out);
        }
    }
    Ok(out)
}

/// Extracts `PROTOCOL_REASON` literal and any `SW_*` path emitted in `fn failure` inside `wire.rs`.
pub(crate) fn extract_wire_reasons(path: &Path) -> Result<BTreeSet<String>, GuardError> {
    let file = parse_rust(path)?;
    let mut out = BTreeSet::new();
    for item in &file.items {
        match item {
            Item::Const(c) if c.ident == "PROTOCOL_REASON" => {
                collect_sw_from_expr(&c.expr, &mut out);
            }
            Item::Fn(f) if f.sig.ident == "failure" => {
                collect_sw_from_block(&f.block, &mut out);
            }
            _ => {}
        }
    }
    Ok(out)
}

fn collect_sw_from_block(block: &Block, out: &mut BTreeSet<String>) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    collect_sw_from_expr(&init.expr, out);
                    if let Some((_, div)) = &init.diverge {
                        collect_sw_from_expr(div, out);
                    }
                }
            }
            Stmt::Expr(expr, _) => collect_sw_from_expr(expr, out),
            Stmt::Macro(m) => {
                let text = m.mac.tokens.to_string();
                for s in scan_quoted_literals(&text) {
                    if s.starts_with("SW_") {
                        out.insert(s);
                    }
                }
            }
            Stmt::Item(_) => {}
        }
    }
}

fn collect_sw_from_expr(expr: &Expr, out: &mut BTreeSet<String>) {
    match expr {
        Expr::Lit(l) => {
            if let Lit::Str(s) = &l.lit {
                let v = s.value();
                if v.starts_with("SW_") {
                    out.insert(v);
                }
            }
        }
        Expr::Path(p) => {
            if let Some(seg) = p.path.segments.last() {
                let s = seg.ident.to_string();
                if s.starts_with("SW_") {
                    out.insert(s);
                }
            }
        }
        Expr::Array(a) => a.elems.iter().for_each(|e| collect_sw_from_expr(e, out)),
        Expr::Assign(a) => {
            collect_sw_from_expr(&a.left, out);
            collect_sw_from_expr(&a.right, out);
        }
        Expr::Binary(b) => {
            collect_sw_from_expr(&b.left, out);
            collect_sw_from_expr(&b.right, out);
        }
        Expr::Block(b) => collect_sw_from_block(&b.block, out),
        Expr::Call(c) => {
            collect_sw_from_expr(&c.func, out);
            c.args.iter().for_each(|e| collect_sw_from_expr(e, out));
        }
        Expr::Cast(c) => collect_sw_from_expr(&c.expr, out),
        Expr::Closure(c) => collect_sw_from_expr(&c.body, out),
        Expr::Field(f) => collect_sw_from_expr(&f.base, out),
        Expr::Group(g) => collect_sw_from_expr(&g.expr, out),
        Expr::If(i) => {
            collect_sw_from_expr(&i.cond, out);
            collect_sw_from_block(&i.then_branch, out);
            if let Some((_, e)) = &i.else_branch {
                collect_sw_from_expr(e, out);
            }
        }
        Expr::Match(m) => {
            collect_sw_from_expr(&m.expr, out);
            for arm in &m.arms {
                collect_sw_from_expr(&arm.body, out);
            }
        }
        Expr::MethodCall(m) => {
            collect_sw_from_expr(&m.receiver, out);
            m.args.iter().for_each(|e| collect_sw_from_expr(e, out));
        }
        Expr::Paren(p) => collect_sw_from_expr(&p.expr, out),
        Expr::Reference(r) => collect_sw_from_expr(&r.expr, out),
        Expr::Return(r) => {
            if let Some(e) = &r.expr {
                collect_sw_from_expr(e, out);
            }
        }
        Expr::Struct(s) => {
            s.fields
                .iter()
                .for_each(|f| collect_sw_from_expr(&f.expr, out));
            if let Some(r) = &s.rest {
                collect_sw_from_expr(r, out);
            }
        }
        Expr::Try(t) => collect_sw_from_expr(&t.expr, out),
        Expr::Tuple(t) => t.elems.iter().for_each(|e| collect_sw_from_expr(e, out)),
        Expr::Unary(u) => collect_sw_from_expr(&u.expr, out),
        Expr::Macro(m) => {
            let text = m.mac.tokens.to_string();
            for s in scan_quoted_literals(&text) {
                if s.starts_with("SW_") {
                    out.insert(s);
                }
            }
        }
        _ => {}
    }
}

fn is_valid_sw_meta_key(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("sw.") else {
        return false;
    };
    !rest.is_empty()
        && !rest.ends_with('.')
        && rest.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        })
}

fn is_test_rs_path(path: &Path) -> bool {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    file_name == "tests.rs"
        || file_name.starts_with("tests_")
        || file_name.ends_with("_tests.rs")
        || file_name.ends_with("_test.rs")
        || path.components().any(|c| c.as_os_str() == "tests")
}

/// Scans non-test Rust and TypeScript source files for `"sw.<key>"` string literals.
pub(crate) fn scan_sw_metadata_literals(
    root: &Path,
    rust_dirs: &[&str],
    ts_dirs: &[&str],
) -> Result<Vec<(String, String)>, GuardError> {
    let mut hits = Vec::new();
    for rel in rust_dirs {
        let dir = root.join(rel);
        if !dir.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&dir).into_iter().filter_map(Result::ok) {
            let path = entry.path();
            if !path.is_file()
                || path.extension().and_then(|e| e.to_str()) != Some("rs")
                || is_test_rs_path(path)
            {
                continue;
            }
            let text = read_text(path)?;
            let Ok(file) = syn::parse_file(&text) else {
                continue;
            };
            let rel_path = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            let mut found = Vec::new();
            collect_sw_meta_from_items(&file.items, &mut found);
            for key in found {
                hits.push((rel_path.clone(), key));
            }
        }
    }
    for rel in ts_dirs {
        let dir = root.join(rel);
        if !dir.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&dir).into_iter().filter_map(Result::ok) {
            let path = entry.path();
            if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("ts") {
                continue;
            }
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if file_name.ends_with(".test.ts")
                || path
                    .components()
                    .any(|c| c.as_os_str() == "test" || c.as_os_str() == "tests")
            {
                continue;
            }
            let text = read_text(path)?;
            let rel_path = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            for s in scan_quoted_literals(&text) {
                if is_valid_sw_meta_key(&s) {
                    hits.push((rel_path.clone(), s));
                }
            }
        }
    }
    Ok(hits)
}

fn collect_sw_meta_from_items(items: &[Item], out: &mut Vec<String>) {
    for item in items {
        match item {
            Item::Mod(ItemMod {
                attrs,
                content: Some((_, inner)),
                ..
            }) if !is_cfg_test(attrs) => collect_sw_meta_from_items(inner, out),
            Item::Fn(ItemFn { attrs, block, .. }) if !is_cfg_test(attrs) => {
                collect_meta_from_block(block, out);
            }
            Item::Const(c) if !is_cfg_test(&c.attrs) => collect_meta_from_expr(&c.expr, out),
            Item::Static(s) if !is_cfg_test(&s.attrs) => collect_meta_from_expr(&s.expr, out),
            Item::Impl(imp) if !is_cfg_test(&imp.attrs) => {
                for it in &imp.items {
                    match it {
                        ImplItem::Fn(f) if !is_cfg_test(&f.attrs) => {
                            collect_meta_from_block(&f.block, out);
                        }
                        ImplItem::Const(c) if !is_cfg_test(&c.attrs) => {
                            collect_meta_from_expr(&c.expr, out);
                        }
                        _ => {}
                    }
                }
            }
            Item::Trait(tr) if !is_cfg_test(&tr.attrs) => {
                for it in &tr.items {
                    if let TraitItem::Fn(f) = it
                        && !is_cfg_test(&f.attrs)
                        && let Some(b) = &f.default
                    {
                        collect_meta_from_block(b, out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_meta_from_block(block: &Block, out: &mut Vec<String>) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    collect_meta_from_expr(&init.expr, out);
                    if let Some((_, d)) = &init.diverge {
                        collect_meta_from_expr(d, out);
                    }
                }
            }
            Stmt::Expr(e, _) => collect_meta_from_expr(e, out),
            Stmt::Item(i) => collect_sw_meta_from_items(std::slice::from_ref(i), out),
            Stmt::Macro(m) => {
                for s in scan_quoted_literals(&m.mac.tokens.to_string()) {
                    if is_valid_sw_meta_key(&s) {
                        out.push(s);
                    }
                }
            }
        }
    }
}

fn collect_meta_from_expr(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Lit(l) => {
            if let Lit::Str(s) = &l.lit {
                let v = s.value();
                if is_valid_sw_meta_key(&v) {
                    out.push(v);
                }
            }
        }
        Expr::Array(a) => a.elems.iter().for_each(|e| collect_meta_from_expr(e, out)),
        Expr::Assign(a) => {
            collect_meta_from_expr(&a.left, out);
            collect_meta_from_expr(&a.right, out);
        }
        Expr::Async(a) => collect_meta_from_block(&a.block, out),
        Expr::Await(a) => collect_meta_from_expr(&a.base, out),
        Expr::Binary(b) => {
            collect_meta_from_expr(&b.left, out);
            collect_meta_from_expr(&b.right, out);
        }
        Expr::Block(b) => collect_meta_from_block(&b.block, out),
        Expr::Call(c) => {
            collect_meta_from_expr(&c.func, out);
            c.args.iter().for_each(|e| collect_meta_from_expr(e, out));
        }
        Expr::Cast(c) => collect_meta_from_expr(&c.expr, out),
        Expr::Closure(c) => collect_meta_from_expr(&c.body, out),
        Expr::Field(f) => collect_meta_from_expr(&f.base, out),
        Expr::ForLoop(f) => {
            collect_meta_from_expr(&f.expr, out);
            collect_meta_from_block(&f.body, out);
        }
        Expr::Group(g) => collect_meta_from_expr(&g.expr, out),
        Expr::If(i) => {
            collect_meta_from_expr(&i.cond, out);
            collect_meta_from_block(&i.then_branch, out);
            if let Some((_, e)) = &i.else_branch {
                collect_meta_from_expr(e, out);
            }
        }
        Expr::Index(i) => {
            collect_meta_from_expr(&i.expr, out);
            collect_meta_from_expr(&i.index, out);
        }
        Expr::Let(l) => collect_meta_from_expr(&l.expr, out),
        Expr::Loop(l) => collect_meta_from_block(&l.body, out),
        Expr::Match(m) => {
            collect_meta_from_expr(&m.expr, out);
            for arm in &m.arms {
                collect_meta_from_expr(&arm.body, out);
            }
        }
        Expr::MethodCall(m) => {
            collect_meta_from_expr(&m.receiver, out);
            m.args.iter().for_each(|e| collect_meta_from_expr(e, out));
        }
        Expr::Paren(p) => collect_meta_from_expr(&p.expr, out),
        Expr::Reference(r) => collect_meta_from_expr(&r.expr, out),
        Expr::Return(r) => {
            if let Some(e) = &r.expr {
                collect_meta_from_expr(e, out);
            }
        }
        Expr::Struct(s) => {
            s.fields
                .iter()
                .for_each(|f| collect_meta_from_expr(&f.expr, out));
            if let Some(r) = &s.rest {
                collect_meta_from_expr(r, out);
            }
        }
        Expr::Try(t) => collect_meta_from_expr(&t.expr, out),
        Expr::Tuple(t) => t.elems.iter().for_each(|e| collect_meta_from_expr(e, out)),
        Expr::Unary(u) => collect_meta_from_expr(&u.expr, out),
        Expr::While(w) => {
            collect_meta_from_expr(&w.cond, out);
            collect_meta_from_block(&w.body, out);
        }
        Expr::Macro(m) => {
            for s in scan_quoted_literals(&m.mac.tokens.to_string()) {
                if is_valid_sw_meta_key(&s) {
                    out.push(s);
                }
            }
        }
        _ => {}
    }
}

fn scan_quoted_literals(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = source.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let quote = bytes[i];
        if quote == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if quote == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        if quote == b'"' || quote == b'\'' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != quote && bytes[j] != b'\n' {
                if bytes[j] == b'\\' {
                    j += 2;
                } else {
                    j += 1;
                }
            }
            if j < bytes.len() && bytes[j] == quote {
                out.push(source[start..j].to_owned());
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    out
}
