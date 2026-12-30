//! C1–C4: static `syn` checks binding `core/intent-types` (`sw-intent-types`) and `families/*/src`.
//!
//! - **C1** (`verb-input-in-intent-types`): every `impl ... Verb for X` in `families/*/src/**/*.rs`
//!   must declare `type Input = sw_intent_types::...` unless exempted in `core/intent-types/exempt.toml`.
//! - **C2** (`intent-name-matches`): every `impl Verb` using `sw_intent_types::*` must have a
//!   `NAME` that matches the struct's `CAPABILITY` constant in `sw-intent-types`.
//! - **C3** (`intent-deny-unknown-fields`, source half): every `struct` in
//!   `core/intent-types/src/**/*.rs` must carry `#[serde(deny_unknown_fields)]`.
//! - **C4** (`intent-skip-serializing-none`): every `Option<T>` field in
//!   `core/intent-types/src/**/*.rs` must carry `skip_serializing_if = "Option::is_none"`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use syn::{Expr, Fields, ImplItem, Item};
use walkdir::WalkDir;

use crate::GuardError;
use crate::intent_types_ast::{
    canonical_type_path, collect_intent_type_imports_fast, collect_variant_names, extract_str_lit,
    has_serde_deny_unknown_fields, has_skip_serializing_if_option_none, is_cfg_test,
    is_option_type, last_type_ident, parse_verb_impl_items, resolve_intent_type, resolve_verb_name,
    type_path_string,
};
use crate::model::{Finding, Severity};

/// Rules evaluated by this module.
pub const RULES: &[&str] = &["C1", "C2", "C3", "C4"];

/// Relative path to the committed exemption list.
pub const EXEMPT_FILE: &str = "core/intent-types/exempt.toml";

/// Parsed `core/intent-types/exempt.toml`.
#[derive(Debug, Default, Deserialize)]
pub struct ExemptFile {
    /// Non-migrated `Verb::Input` types keyed as `"<rel-path>::<ImplType>::<InputType>"`.
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    /// Pre-existing golden schemas lacking `"additionalProperties": false`, keyed by capability name.
    #[serde(default)]
    pub additional_properties: BTreeMap<String, String>,
    /// Family capabilities in `core/names/src/generated.rs` awaiting golden `tests/schemas.json` snapshots.
    #[serde(default)]
    pub schemas: BTreeMap<String, String>,
}

/// Loads `root/core/intent-types/exempt.toml` if present, otherwise returns empty exemptions.
pub fn load_exempt(root: &Path) -> Result<ExemptFile, GuardError> {
    let path = root.join(EXEMPT_FILE);
    if !path.is_file() {
        return Ok(ExemptFile::default());
    }
    let text = std::fs::read_to_string(&path).map_err(|source| GuardError::Io {
        path: path.clone(),
        source,
    })?;
    toml::from_str(&text).map_err(|e| GuardError::TomlParse(format!("{EXEMPT_FILE}: {e}")))
}

/// Runs C1, C2, C3 (source half), and C4 against `root`.
pub fn check(root: &Path) -> Result<Vec<Finding>, GuardError> {
    let exempt = load_exempt(root)?;
    let mut findings = Vec::new();
    let capabilities = check_intent_types_leaf(root, &mut findings)?;
    check_family_verbs(root, &exempt, &capabilities, &mut findings)?;
    Ok(findings)
}

/// Scans `core/intent-types/src/**/*.rs` for C3 (source), C4, and builds `StructName -> CAPABILITY`.
fn check_intent_types_leaf(
    root: &Path,
    findings: &mut Vec<Finding>,
) -> Result<BTreeMap<String, String>, GuardError> {
    let mut capabilities = BTreeMap::new();
    let src_dir = root.join("core/intent-types/src");
    if !src_dir.is_dir() {
        return Ok(capabilities);
    }

    for path in collect_rs_files(&src_dir) {
        let rel = rel_path(root, &path);
        let text = std::fs::read_to_string(&path).map_err(|source| GuardError::Io {
            path: path.clone(),
            source,
        })?;
        let file = syn::parse_file(&text).map_err(|e| {
            GuardError::TomlParse(format!(
                "{rel}: Rust parse error while checking intent-types: {e}"
            ))
        })?;
        let mod_prefix = module_prefix(&src_dir, &path);
        for item in &file.items {
            match item {
                Item::Struct(s) if !is_cfg_test(&s.attrs) => {
                    let name = s.ident.to_string();
                    if !has_serde_deny_unknown_fields(&s.attrs) {
                        findings.push(Finding::new(
                            "C3",
                            "intent-deny-unknown-fields",
                            Severity::Error,
                            rel.clone(),
                            format!(
                                "struct `{name}` in sw-intent-types must carry #[serde(deny_unknown_fields)]"
                            ),
                        ));
                    }
                    if let Fields::Named(fields) = &s.fields {
                        for field in &fields.named {
                            let fname = field
                                .ident
                                .as_ref()
                                .map(ToString::to_string)
                                .unwrap_or_else(|| "<unnamed>".to_owned());
                            if is_option_type(&field.ty)
                                && !has_skip_serializing_if_option_none(&field.attrs)
                            {
                                findings.push(Finding::new(
                                    "C4",
                                    "intent-skip-serializing-none",
                                    Severity::Error,
                                    rel.clone(),
                                    format!(
                                        "Option field `{name}.{fname}` must carry #[serde(skip_serializing_if = \"Option::is_none\")]"
                                    ),
                                ));
                            }
                        }
                    }
                }
                Item::Impl(imp) if !is_cfg_test(&imp.attrs) => {
                    let Some((trait_path, _)) = &imp.trait_ else {
                        continue;
                    };
                    if trait_path
                        .segments
                        .last()
                        .is_none_or(|seg| seg.ident != "TypedIntent")
                    {
                        continue;
                    }
                    let Some(self_name) = last_type_ident(&imp.self_ty) else {
                        continue;
                    };
                    for item in &imp.items {
                        if let ImplItem::Const(c) = item
                            && c.ident == "CAPABILITY"
                            && let Some(cap) = extract_str_lit(&c.expr)
                        {
                            let qualified = if mod_prefix.is_empty() {
                                self_name.clone()
                            } else {
                                format!("{mod_prefix}::{self_name}")
                            };
                            capabilities.insert(qualified, cap.clone());
                            capabilities.entry(self_name.clone()).or_insert(cap);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(capabilities)
}

/// Scans `families/*/src/**/*.rs` for C1 and C2.
fn check_family_verbs(
    root: &Path,
    exempt: &ExemptFile,
    capabilities: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) -> Result<(), GuardError> {
    let families_dir = root.join("families");
    if !families_dir.is_dir() {
        return Ok(());
    }

    let mut fam_dirs = Vec::new();
    let entries = std::fs::read_dir(&families_dir).map_err(|source| GuardError::Io {
        path: families_dir.clone(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| GuardError::Io {
            path: families_dir.clone(),
            source,
        })?;
        let src = entry.path().join("src");
        if src.is_dir() {
            fam_dirs.push(src);
        }
    }
    fam_dirs.sort();

    let mut seen_exempt_keys = BTreeSet::new();
    for src_dir in fam_dirs {
        for path in collect_rs_files(&src_dir) {
            let text = std::fs::read_to_string(&path).map_err(|source| GuardError::Io {
                path: path.clone(),
                source,
            })?;
            // Sound pre-filter: any `impl Verb` declaring `type Input = ...;` contains both.
            if !text.contains("Verb") || !text.contains("type Input") {
                continue;
            }
            let rel = rel_path(root, &path);
            let imports = collect_intent_type_imports_fast(&text);
            let variants = collect_variant_names(&text);
            let items = parse_verb_impl_items(&text);
            visit_items_for_verbs(
                &rel,
                &items,
                &imports,
                &variants,
                exempt,
                capabilities,
                &mut seen_exempt_keys,
                findings,
            );
        }
    }

    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal AST walk passes read-only lookup maps and output buffers"
)]
fn visit_items_for_verbs(
    rel: &str,
    items: &[Item],
    imports: &BTreeMap<String, String>,
    variants: &BTreeMap<String, String>,
    exempt: &ExemptFile,
    capabilities: &BTreeMap<String, String>,
    seen_exempt_keys: &mut BTreeSet<String>,
    findings: &mut Vec<Finding>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !is_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    visit_items_for_verbs(
                        rel,
                        inner,
                        imports,
                        variants,
                        exempt,
                        capabilities,
                        seen_exempt_keys,
                        findings,
                    );
                }
            }
            Item::Impl(imp) if !is_cfg_test(&imp.attrs) => {
                let Some((trait_path, _)) = &imp.trait_ else {
                    continue;
                };
                if trait_path
                    .segments
                    .last()
                    .is_none_or(|seg| seg.ident != "Verb")
                {
                    continue;
                }
                let verb_ty = canonical_type_path(&imp.self_ty);
                let mut input_path: Option<String> = None;
                let mut name_expr: Option<&Expr> = None;
                for impl_item in &imp.items {
                    match impl_item {
                        ImplItem::Type(t) if t.ident == "Input" => {
                            input_path = Some(type_path_string(&t.ty));
                        }
                        ImplItem::Const(c) if c.ident == "NAME" => {
                            name_expr = Some(&c.expr);
                        }
                        _ => {}
                    }
                }
                let Some(raw_input) = input_path else {
                    continue;
                };
                if let Some(intent_key) = resolve_intent_type(&raw_input, imports) {
                    check_c2(
                        rel,
                        &verb_ty,
                        &intent_key,
                        name_expr,
                        variants,
                        capabilities,
                        findings,
                    );
                } else {
                    let key = format!("{rel}::{verb_ty}::{raw_input}");
                    if exempt.inputs.contains_key(&key) {
                        seen_exempt_keys.insert(key);
                    } else {
                        findings.push(Finding::new(
                            "C1",
                            "verb-input-in-intent-types",
                            Severity::Error,
                            rel.to_owned(),
                            format!(
                                "impl Verb for `{verb_ty}` uses local input `{raw_input}` not in sw_intent_types::* and not listed in {EXEMPT_FILE} (`{key}`)"
                            ),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}

fn check_c2(
    rel: &str,
    verb_ty: &str,
    intent_key: &str,
    name_expr: Option<&Expr>,
    variants: &BTreeMap<String, String>,
    capabilities: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) {
    let expected_cap = capabilities.get(intent_key).or_else(|| {
        intent_key
            .rsplit("::")
            .next()
            .and_then(|short| capabilities.get(short))
    });
    let Some(expected_cap) = expected_cap else {
        findings.push(Finding::new(
            "C2",
            "intent-name-matches",
            Severity::Error,
            rel.to_owned(),
            format!(
                "impl Verb for `{verb_ty}` uses `sw_intent_types::{intent_key}`, which has no `TypedIntent::CAPABILITY` constant"
            ),
        ));
        return;
    };
    let Some(expr) = name_expr else {
        findings.push(Finding::new(
            "C2",
            "intent-name-matches",
            Severity::Error,
            rel.to_owned(),
            format!("impl Verb for `{verb_ty}` is missing `const NAME`"),
        ));
        return;
    };
    match resolve_verb_name(expr, variants, capabilities) {
        Some(actual) if actual == *expected_cap => {}
        Some(actual) => findings.push(Finding::new(
            "C2",
            "intent-name-matches",
            Severity::Error,
            rel.to_owned(),
            format!(
                "impl Verb for `{verb_ty}` declares NAME `{actual}` but `sw_intent_types::{intent_key}::CAPABILITY` is `{expected_cap}`"
            ),
        )),
        None => findings.push(Finding::new(
            "C2",
            "intent-name-matches",
            Severity::Error,
            rel.to_owned(),
            format!(
                "impl Verb for `{verb_ty}` uses `sw_intent_types::{intent_key}` (`{expected_cap}`) but its `NAME` could not be verified statically"
            ),
        )),
    }
}

fn collect_rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file() && e.path().extension().is_some_and(|x| x == "rs"))
        .map(|e| e.into_path())
        .collect();
    files.sort();
    files
}

fn rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn module_prefix(src_dir: &Path, path: &Path) -> String {
    let Ok(rel) = path.strip_prefix(src_dir) else {
        return String::new();
    };
    let stem = rel.with_extension("");
    stem.components()
        .filter_map(|c| c.as_os_str().to_str())
        .filter(|s| *s != "lib" && *s != "mod")
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>()
        .join("::")
}
