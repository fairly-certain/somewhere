//! Cross-component wiring and ratchet invariants ported from `tools/internal/checktier`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use sw_checks::{Inputs, Tier, Tools, choose};
use walkdir::WalkDir;

const ROLE_KINDS_FILE: &str = "daemon/extensions/src/roles/kinds.rs";
const BUNDLE_MATRIX_FILE: &str = "testing/conformance/src/bundle_matrix.rs";
const EXTENSIONS_MANIFEST_FILE: &str = "daemon/extensions/src/manifest.rs";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

fn read_rel(root: &Path, rel: &str) -> String {
    let path = root.join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn strip_c_style_comments(src: &str, keep_templates: bool) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'"' || ch == b'\'' || (keep_templates && ch == b'`') {
            let quote = ch;
            out.push(ch as char);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                out.push(c as char);
                i += 1;
                if c == b'\\' && i < bytes.len() {
                    out.push(bytes[i] as char);
                    i += 1;
                    continue;
                }
                if c == quote {
                    break;
                }
            }
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                if i + 1 < bytes.len() {
                    i += 2;
                }
                continue;
            }
        }
        out.push(ch as char);
        i += 1;
    }
    out
}

fn strip_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_string {
            out.push(ch as char);
            if ch == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if ch == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if src[i..].starts_with("'\"'") || src[i..].starts_with("'\\\"'") {
            out.push_str("'_'");
            if let Some(rel_end) = src[i + 1..].find('\'') {
                i += rel_end + 2;
                continue;
            }
        }
        if ch == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }
        if src[i..].starts_with("//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                out.push('\n');
                i += 1;
            }
            continue;
        }
        if src[i..].starts_with("/*") {
            let Some(end) = src[i + 2..].find("*/") else {
                return out;
            };
            let block = &src[i..i + 2 + end + 2];
            for _ in block.bytes().filter(|b| *b == b'\n') {
                out.push('\n');
            }
            i += 2 + end + 2;
            continue;
        }
        out.push(ch as char);
        i += 1;
    }
    out
}

fn rust_delimited<'a>(
    src: &'a str,
    anchor: &str,
    opener: u8,
    closer: u8,
    lead: &str,
) -> Option<&'a str> {
    let at = src.find(anchor)?;
    let mut rest = &src[at + anchor.len()..];
    if !lead.is_empty() {
        let l = rest.find(lead)?;
        rest = &rest[l + lead.len()..];
    }
    let start = rest.as_bytes().iter().position(|b| *b == opener)?;
    let bytes = rest.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut i = start;
    while i < bytes.len() {
        let c = bytes[i];
        if in_string {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
        } else if c == opener {
            depth += 1;
        } else if c == closer {
            depth -= 1;
            if depth == 0 {
                return Some(&rest[start + 1..i]);
            }
        }
        i += 1;
    }
    None
}

fn rust_statement_end(src: &str, from: usize) -> usize {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut i = from;
    while i < bytes.len() {
        let c = bytes[i];
        if in_string {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
        } else if matches!(c, b'(' | b'[' | b'{') {
            depth += 1;
        } else if matches!(c, b')' | b']' | b'}') {
            depth = depth.saturating_sub(1);
        } else if c == b';' && depth == 0 {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn quoted_strings(src: &str) -> Vec<String> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() {
                    s.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if c == q {
                    i += 1;
                    break;
                }
                s.push(c as char);
                i += 1;
            }
            out.push(s);
            continue;
        }
        i += 1;
    }
    out
}

fn extract_docker_fallback_sockets(path: &Path, signature: &str) -> Vec<String> {
    let src = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let body = rust_delimited(&src, signature, b'{', b'}', "")
        .unwrap_or_else(|| panic!("could not locate {signature} in {}", path.display()));
    quoted_strings(body)
        .into_iter()
        .filter(|s| s.ends_with("docker.sock"))
        .collect()
}

fn check_non_empty_file(path: &Path) -> Result<(), String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.is_dir() {
        return Err(format!("{} is a directory, want file", path.display()));
    }
    if meta.len() == 0 {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(())
}

fn provider_imports_sdk(src: &str) -> bool {
    let code = strip_c_style_comments(src, true);
    code.contains("from \"@somewhere/provider-sdk")
        || code.contains("from '@somewhere/provider-sdk")
        || code.contains("sdk/ts/provider-sdk")
            && (code.contains("import") || code.contains("export"))
}

fn check_mock_sh_portability(src: &str) -> (bool, bool) {
    let code = strip_c_style_comments(src, true);
    let spawns_sh = [
        "spawn([\"sh\"",
        "spawn(['sh'",
        "spawn(\"sh\"",
        "spawn('sh'",
        "spawnSync([\"sh\"",
        "spawnSync(['sh'",
        "spawnSync(\"sh\"",
        "spawnSync('sh'",
        "spawn([\"/bin/sh\"",
        "spawn([\"/usr/bin/sh\"",
        "spawnSync(\"/bin/sh\"",
        "spawnSync(\"/usr/bin/sh\"",
    ]
    .iter()
    .any(|needle| code.contains(needle))
        || (["[\"sh\",", "['sh',", "[\"/bin/sh\",", "[\"/usr/bin/sh\","]
            .iter()
            .any(|needle| code.contains(needle))
            && (code.contains("spawn(argv") || code.contains("spawnSync(argv")));
    let handles_bin_true = code.contains("\"/bin/true\"") || code.contains("'/bin/true'");
    (spawns_sh, handles_bin_true)
}

fn check_allocatable_provider_lifecycle_verbs(src: &str) -> Result<(), String> {
    let code = strip_c_style_comments(src, true);
    if !code.contains("allocation: \"allocate\"") && !code.contains("allocation: 'allocate'") {
        return Ok(());
    }
    let mut verbs = BTreeSet::new();
    let mut rest = code.as_str();
    while let Some(pos) = rest.find("verbs:") {
        let after = rest[pos + "verbs:".len()..].trim_start();
        if after.starts_with('[')
            && let Some(end) = after.find(']')
        {
            for s in quoted_strings(&after[1..end]) {
                verbs.insert(s);
            }
        }
        rest = &rest[pos + "verbs:".len()..];
    }
    if verbs.is_empty() {
        return Err(
            "declares allocation: \"allocate\" but has no verbs: [...] array advertising \"start\" and \"stop\""
                .to_owned(),
        );
    }
    let mut missing = Vec::new();
    for required in ["start", "stop"] {
        if !verbs.contains(required) {
            missing.push(format!("\"{required}\""));
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "declares allocation: \"allocate\" but verbs: [...] is missing {}",
            missing.join(" and ")
        ));
    }
    Ok(())
}

fn validate_package_json_scripts(pkg_path: &Path) -> Result<(), String> {
    let raw =
        fs::read_to_string(pkg_path).map_err(|e| format!("read {}: {e}", pkg_path.display()))?;
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", pkg_path.display()))?;
    if val.get("bin").is_none_or(serde_json::Value::is_null) {
        return Err(format!(
            "{} must declare a bin entrypoint",
            pkg_path.display()
        ));
    }
    for script in ["build", "test"] {
        let present = val
            .get("scripts")
            .and_then(|s| s.get(script))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !present {
            return Err(format!(
                "{} must declare scripts.{script}",
                pkg_path.display()
            ));
        }
    }
    Ok(())
}

fn parse_match_arms(body: &str, prefix: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for segment in body.split(',') {
        let Some(pos) = segment.find(prefix) else {
            continue;
        };
        let rest = &segment[pos + prefix.len()..];
        let variant_end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let variant = &rest[..variant_end];
        let Some(arrow) = rest[variant_end..].find("=>") else {
            continue;
        };
        if let Some(key) = quoted_strings(&rest[variant_end + arrow + 2..])
            .into_iter()
            .next()
        {
            out.insert(variant.to_owned(), key);
        }
    }
    out
}

fn check_bundle_role_matrix_parity(kinds: &str, matrix: &str, manifest: &str) -> Vec<String> {
    let kinds = strip_rust_comments(kinds);
    let matrix = strip_rust_comments(matrix);
    let manifest = strip_rust_comments(manifest);
    let mut problems = Vec::new();

    let Some(registry_body) =
        rust_delimited(&kinds, "pub const REGISTERED_ROLE_KINDS", b'[', b']', "= &")
    else {
        return vec![format!(
            "{ROLE_KINDS_FILE} has no REGISTERED_ROLE_KINDS array"
        )];
    };
    let registered = quoted_strings(registry_body);
    if registered.is_empty() {
        problems.push(format!(
            "{ROLE_KINDS_FILE}: REGISTERED_ROLE_KINDS lists no role kind"
        ));
    }
    let mut seen = BTreeSet::new();
    for kind in &registered {
        if !seen.insert(kind.clone()) {
            problems.push(format!(
                "role kind \"{kind}\" is registered twice in {ROLE_KINDS_FILE}"
            ));
        }
    }

    match (
        rust_delimited(&kinds, "pub const ALL", b'[', b']', "= "),
        rust_delimited(&kinds, "pub const fn manifest_key", b'{', b'}', ""),
    ) {
        (Some(all_body), Some(key_body)) => {
            let key_of = parse_match_arms(key_body, "RoleKind::");
            let mut from_all = Vec::new();
            let mut rest = all_body;
            while let Some(pos) = rest.find("RoleKind::") {
                let after = &rest[pos + "RoleKind::".len()..];
                let end = after
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(after.len());
                let variant = &after[..end];
                if let Some(key) = key_of.get(variant) {
                    from_all.push(key.clone());
                } else {
                    problems.push(format!(
                        "RoleKind::{variant} is in RoleKind::ALL but RoleKind::manifest_key names no key for it"
                    ));
                }
                rest = &after[end..];
            }
            if registered != from_all {
                problems.push(format!(
                    "REGISTERED_ROLE_KINDS is {registered:?}, but RoleKind::ALL's manifest keys are {from_all:?}"
                ));
            }
        }
        _ => {
            problems.push(format!(
                "{ROLE_KINDS_FILE} has no RoleKind::ALL or RoleKind::manifest_key"
            ));
        }
    }

    let Some(surface_body) = rust_delimited(&matrix, "pub const fn manifest_key", b'{', b'}', "")
    else {
        problems.push(format!(
            "{BUNDLE_MATRIX_FILE} has no BundleSurface::manifest_key"
        ));
        return problems;
    };
    let surface_key = parse_match_arms(surface_body, "BundleSurface::");
    let Some(matrix_body) = rust_delimited(
        &matrix,
        "pub const BUNDLE_CONFORMANCE_MATRIX",
        b'[',
        b']',
        "= &",
    ) else {
        problems.push(format!(
            "{BUNDLE_MATRIX_FILE} has no BUNDLE_CONFORMANCE_MATRIX array"
        ));
        return problems;
    };

    let mut entries: BTreeMap<String, usize> = BTreeMap::new();
    let mut rest = matrix_body;
    while let Some(pos) = rest.find("exercised(") {
        let after = rest[pos + "exercised(".len()..].trim_start();
        if let Some(stripped) = after.strip_prefix("BundleSurface::") {
            let end = stripped
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(stripped.len());
            let variant = &stripped[..end];
            if let Some(key) = surface_key.get(variant) {
                *entries.entry(key.clone()).or_default() += 1;
            } else {
                problems.push(format!(
                    "BUNDLE_CONFORMANCE_MATRIX exercises BundleSurface::{variant}, which has no key"
                ));
            }
        }
        rest = &rest[pos + "exercised(".len()..];
    }
    let mut rest = matrix_body;
    while let Some(pos) = rest.find("manifest_key:") {
        let after = &rest[pos + "manifest_key:".len()..];
        if let Some(key) = quoted_strings(after).into_iter().next() {
            *entries.entry(key).or_default() += 1;
        }
        rest = after;
    }

    if entries.is_empty() {
        problems.push(format!(
            "{BUNDLE_MATRIX_FILE}: BUNDLE_CONFORMANCE_MATRIX has no entry"
        ));
    }
    for (key, count) in &entries {
        if *count > 1 {
            problems.push(format!(
                "\"{key}\" has {count} BUNDLE_CONFORMANCE_MATRIX entries in {BUNDLE_MATRIX_FILE}; want one"
            ));
        }
        if key.ends_with("_role") && !seen.contains(key) {
            problems.push(format!(
                "BUNDLE_CONFORMANCE_MATRIX covers \"{key}\", which {ROLE_KINDS_FILE} does not register"
            ));
        }
    }
    for kind in &registered {
        if !entries.contains_key(kind) {
            problems.push(format!(
                "role kind \"{kind}\" is registered in {ROLE_KINDS_FILE} but has no BUNDLE_CONFORMANCE_MATRIX entry in {BUNDLE_MATRIX_FILE}"
            ));
        }
    }

    let Some(pos) = manifest.find("let has_role =") else {
        problems.push(format!(
            "{EXTENSIONS_MANIFEST_FILE} no longer computes has_role"
        ));
        return problems;
    };
    let start = pos + "let has_role =".len();
    let end = rust_statement_end(&manifest, start);
    let stmt = &manifest[start..end];
    if !stmt.contains("RoleKind::ALL") || !stmt.contains("declared_by") {
        problems.push(format!(
            "{EXTENSIONS_MANIFEST_FILE}: has_role does not count roles through RoleKind::ALL and declared_by"
        ));
    }
    for token in stmt.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if token.ends_with("_role") {
            problems.push(format!(
                "{EXTENSIONS_MANIFEST_FILE}: has_role detects roles around the registry ({token})"
            ));
        }
    }
    problems
}

fn harness_less_targets(manifest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_test = false;
    let mut name = String::new();
    let mut off = false;
    let flush = |in_test: &mut bool, name: &mut String, off: &mut bool, out: &mut Vec<String>| {
        if *in_test && *off && !name.is_empty() {
            out.push(std::mem::take(name));
        }
        *in_test = false;
        name.clear();
        *off = false;
    };
    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            flush(&mut in_test, &mut name, &mut off, &mut out);
            in_test = line == "[[test]]";
            continue;
        }
        if !in_test {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "name" => name = v.trim().trim_matches('"').to_owned(),
                "harness" => off = v.trim() == "false",
                _ => {}
            }
        }
    }
    flush(&mut in_test, &mut name, &mut off, &mut out);
    out
}

fn is_rust_doctest_fence(info: &str) -> bool {
    let tokens: Vec<&str> = info
        .trim()
        .split([',', ' ', '\t'])
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return true;
    }
    tokens.iter().any(|tok| {
        matches!(
            *tok,
            "rust" | "compile_fail" | "no_run" | "should_panic" | "standalone_crate" | "ignore"
        ) || tok.starts_with("edition")
            || tok.starts_with('E')
    })
}

fn crate_has_doctests(crate_dir: &Path) -> bool {
    let src_dir = crate_dir.join("src");
    if !src_dir.is_dir() {
        return false;
    }
    for entry in WalkDir::new(&src_dir).into_iter().filter_map(Result::ok) {
        if !entry.file_type().is_file()
            || entry.path().extension().and_then(|e| e.to_str()) != Some("rs")
        {
            continue;
        }
        let text = fs::read_to_string(entry.path()).expect("read rs");
        let mut open = false;
        for line in text.lines() {
            let trimmed = line.trim_start();
            let doc = trimmed
                .strip_prefix("///")
                .or_else(|| trimmed.strip_prefix("//!"));
            if let Some(rest) = doc
                && let Some(info) = rest.trim_start().strip_prefix("```")
            {
                if !open {
                    if is_rust_doctest_fence(info) {
                        return true;
                    }
                    open = true;
                } else {
                    open = false;
                }
            }
        }
        let mut rest = text.as_str();
        while let Some(pos) = rest.find("include_str!(") {
            let after = &rest[pos + "include_str!(".len()..];
            if let Some(end) = after.find(')') {
                if let Some(rel) = quoted_strings(&after[..end]).into_iter().next() {
                    let doc_path = entry.path().parent().expect("parent").join(rel);
                    if let Ok(doc_text) = fs::read_to_string(&doc_path) {
                        let mut md_open = false;
                        for line in doc_text.lines() {
                            if let Some(info) = line.strip_prefix("```") {
                                if !md_open {
                                    if is_rust_doctest_fence(info) {
                                        return true;
                                    }
                                    md_open = true;
                                } else {
                                    md_open = false;
                                }
                            }
                        }
                    }
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    false
}

fn script_list_var(script: &str, name: &str) -> Vec<String> {
    let prefix = format!("{name}=\"");
    for line in script.lines() {
        if let Some(rest) = line.strip_prefix(&prefix)
            && let Some(val) = rest.strip_suffix('"')
        {
            return val.split_whitespace().map(str::to_owned).collect();
        }
    }
    panic!("rust-test.sh has no {name}=\"...\" line");
}

fn read_all_make_recipes(root: &Path) -> String {
    let mut out = read_rel(root, "Makefile");
    for entry in fs::read_dir(root.join("tools/mk")).expect("read tools/mk") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("mk") {
            out.push('\n');
            out.push_str(&fs::read_to_string(&path).expect("read mk"));
        }
    }
    out
}

fn workflow_env_goprivate(text: &str) -> Option<String> {
    let mut in_env = false;
    for line in text.lines() {
        if line == "env:" {
            in_env = true;
            continue;
        }
        if in_env {
            if !line.starts_with(' ') && !line.trim().is_empty() {
                break;
            }
            if let Some(rest) = line.trim().strip_prefix("GOPRIVATE:") {
                return Some(rest.trim().trim_matches('"').trim_matches('\'').to_owned());
            }
        }
    }
    None
}

#[test]
fn docker_socket_fallback_parity() {
    let root = repo_root();
    let provider = extract_docker_fallback_sockets(
        &root.join("providers/compute/docker/src/socket.rs"),
        "pub fn socket_candidates(",
    );
    let bundle = extract_docker_fallback_sockets(
        &root.join("daemon/bundle/src/docker_socket.rs"),
        "pub fn docker_socket_candidates(",
    );
    assert!(!provider.is_empty(), "empty provider socket list");
    assert_eq!(
        bundle, provider,
        "Docker fallback socket parity broken between daemon/bundle and providers/compute/docker"
    );
}

#[test]
fn compute_provider_package_scripts() {
    let root = repo_root();
    let base = root.join("providers/compute");
    for entry in fs::read_dir(&base).expect("read providers/compute") {
        let dir = entry.expect("entry").path();
        if !dir.is_dir() {
            continue;
        }
        let pkg = dir.join("package.json");
        if pkg.is_file() {
            validate_package_json_scripts(&pkg).unwrap_or_else(|e| panic!("{e}"));
        }
    }
}

#[test]
fn compute_provider_sdk_and_mock_portability() {
    let root = repo_root();
    let base = root.join("providers/compute");
    let mut saw_ts = false;
    let mut saw_portable_mock = false;

    for entry in fs::read_dir(&base).expect("read providers/compute") {
        let dir = entry.expect("entry").path();
        if !dir.is_dir() {
            continue;
        }
        let has_pkg = dir.join("package.json").is_file();
        let has_cargo = dir.join("Cargo.toml").is_file();
        let provider_ts = dir.join("src/provider.ts");
        if provider_ts.is_file() {
            saw_ts = true;
            let src = fs::read_to_string(&provider_ts).expect("read provider.ts");
            assert!(
                provider_imports_sdk(&src),
                "{} must import from @somewhere/provider-sdk",
                provider_ts.display()
            );
        } else if has_pkg && !has_cargo {
            panic!("{} is missing src/provider.ts", dir.display());
        }
        if has_pkg {
            check_non_empty_file(&dir.join("conform.yaml")).unwrap_or_else(|e| panic!("{e}"));
        }
        let test_dir = dir.join("test");
        if test_dir.is_dir() {
            for mock in fs::read_dir(&test_dir).expect("read test dir") {
                let path = mock.expect("mock entry").path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !name.starts_with("mock") || !name.ends_with(".ts") {
                    continue;
                }
                let src = fs::read_to_string(&path).expect("read mock");
                let (spawns_sh, handles_bin_true) = check_mock_sh_portability(&src);
                if spawns_sh {
                    assert!(
                        handles_bin_true,
                        "{} spawns host \"sh\" without handling \"/bin/true\" portably",
                        path.display()
                    );
                    saw_portable_mock = true;
                }
            }
        }
    }
    assert!(saw_ts, "expected TypeScript compute providers");
    assert!(
        saw_portable_mock,
        "expected at least one portable sh-spawning compute mock"
    );
}

#[test]
fn compute_provider_sdk_and_mock_portability_helpers() {
    assert!(provider_imports_sdk(
        r#"import { defineComputeProvider } from "@somewhere/provider-sdk";"#
    ));
    assert!(!provider_imports_sdk(
        "// import { defineComputeProvider } from \"@somewhere/provider-sdk\";\nexport const x = 1;"
    ));
    let (spawns, portable) = check_mock_sh_portability(
        r#"// Probe uses "/bin/true"
const proc = Bun.spawn(["sh", "-c", rawCmd], { stdout: "pipe" });"#,
    );
    assert!(spawns && !portable);
    let (spawns, portable) = check_mock_sh_portability(
        r#"if (cmd === "/bin/true") return;
const proc = spawnSync("sh", ["-c", cmd]);"#,
    );
    assert!(spawns && portable);
}

#[test]
fn compute_provider_allocatable_lifecycle_verb_coupling() {
    let root = repo_root();
    let base = root.join("providers/compute");
    for entry in fs::read_dir(&base).expect("read providers/compute") {
        let dir = entry.expect("entry").path();
        if !dir.is_dir() {
            continue;
        }
        let provider_ts = dir.join("src/provider.ts");
        if provider_ts.is_file() {
            let src = fs::read_to_string(&provider_ts).expect("read provider.ts");
            check_allocatable_provider_lifecycle_verbs(&src)
                .unwrap_or_else(|e| panic!("{}: {e}", provider_ts.display()));
        }
    }
    assert!(
        check_allocatable_provider_lifecycle_verbs(
            r#"export const p = { verbs: ["inventory", "allocate", "start", "stop"], constraints: { allocation: "allocate" } };"#
        )
        .is_ok()
    );
    assert!(
        check_allocatable_provider_lifecycle_verbs(
            r#"export const p = { verbs: ["inventory", "allocate", /* "stop" */ "start"], constraints: { allocation: "allocate" } };"#
        )
        .is_err()
    );
    assert!(
        check_allocatable_provider_lifecycle_verbs(
            r#"export const p = { verbs: ["inventory", "run"], constraints: { allocation: "enroll" } };"#
        )
        .is_ok()
    );
}

#[test]
fn ingress_and_network_provider_package_scripts() {
    let root = repo_root();
    for family in ["ingress", "network"] {
        let base = root.join("providers").join(family);
        if !base.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&base).expect("read provider family") {
            let pkg = entry.expect("entry").path().join("package.json");
            if pkg.is_file() {
                validate_package_json_scripts(&pkg).unwrap_or_else(|e| panic!("{e}"));
            }
        }
    }
}

#[test]
fn typescript_packages_have_tsconfig_coverage() {
    let root = repo_root();
    let mut pkg_roots = Vec::new();
    let clients_ts = root.join("clients/ts");
    if clients_ts.is_dir() {
        pkg_roots.push(clients_ts);
    }
    for parent in [
        root.join("sdk/ts"),
        root.join("providers/compute"),
        root.join("providers/ingress"),
        root.join("providers/network"),
    ] {
        if !parent.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&parent).expect("read ts parent") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                pkg_roots.push(path);
            }
        }
    }
    assert!(!pkg_roots.is_empty(), "found no TS package roots");

    for pkg_root in pkg_roots {
        let mut ts_dirs = BTreeSet::new();
        for entry in WalkDir::new(&pkg_root).into_iter().filter_entry(|e| {
            let name = e.file_name().to_str().unwrap_or("");
            !matches!(name, "node_modules" | "dist" | "target" | ".git")
        }) {
            let entry = entry.expect("walk entry");
            if entry.file_type().is_file()
                && matches!(
                    entry.path().extension().and_then(|e| e.to_str()),
                    Some("ts" | "tsx")
                )
                && let Some(dir) = entry.path().parent()
            {
                ts_dirs.insert(dir.to_path_buf());
            }
        }
        for dir in ts_dirs {
            let mut has_tsconfig = false;
            let mut nearest_pkg = None;
            let mut cur = dir.as_path();
            loop {
                if cur.join("tsconfig.json").is_file() {
                    has_tsconfig = true;
                }
                if nearest_pkg.is_none() && cur.join("package.json").is_file() {
                    nearest_pkg = Some(cur);
                }
                if cur == pkg_root {
                    break;
                }
                let Some(parent) = cur.parent() else {
                    break;
                };
                cur = parent;
            }
            assert!(
                has_tsconfig,
                "{} contains TS files but has no tsconfig.json within {}",
                dir.display(),
                pkg_root.display()
            );
            if let Some(pkg) = nearest_pkg {
                assert!(
                    pkg.join("tsconfig.json").is_file(),
                    "{} has package.json and TS sources ({}) but is missing tsconfig.json",
                    pkg.display(),
                    dir.display()
                );
            }
        }
    }
}

#[test]
fn vpn_gateway_prefix_and_socket_parity() {
    let root = repo_root();
    let go_cfg = read_rel(&root, "runtime/internal/workvpn/config.go");
    let rust_ledger = read_rel(&root, "core/vpn-types/src/gateway_ledger.rs");
    for prefix in ["198.18.0.0/20", "198.18.0.0/17", "198.18.128.0/17"] {
        assert!(
            go_cfg.contains(prefix),
            "runtime/internal/workvpn/config.go missing {prefix}"
        );
        assert!(
            rust_ledger.contains(prefix),
            "core/vpn-types/src/gateway_ledger.rs missing {prefix}"
        );
    }
    let rust_vpn = read_rel(&root, "daemon/vpn-host/src/paths.rs");
    for sock in [
        "/var/run/somewhere/netd/control.sock",
        "/run/somewhere/netd/control.sock",
    ] {
        assert!(
            rust_vpn.contains(sock),
            "daemon/vpn-host/src/paths.rs missing root socket {sock}"
        );
    }
}

#[test]
fn sw_netd_packaging_parity() {
    let root = repo_root();
    let go_mk = read_rel(&root, "tools/mk/go.mk");
    for out in [
        "dist/darwin-arm64/sw-netd",
        "dist/linux-arm64/sw-netd",
        "dist/linux-amd64/sw-netd",
    ] {
        assert!(
            go_mk
                .lines()
                .any(|l| l.contains(out) && l.contains("./cmd/sw-netd")),
            "tools/mk/go.mk missing build-cross line compiling ./cmd/sw-netd into {out}"
        );
    }
    for stale in [
        "dist/darwin-arm64/somewhere",
        "dist/linux-arm64/somewhere",
        "dist/linux-amd64/somewhere",
    ] {
        assert!(
            go_mk.contains("rm -f") && go_mk.contains(stale),
            "tools/mk/go.mk build-cross must clean stale {stale}"
        );
    }

    let formula = read_rel(&root, "tools/scripts/render-homebrew-formula.sh");
    let install_idx = formula.find("def install").expect("def install");
    assert!(
        formula[install_idx..].contains("sw-netd"),
        "render-homebrew-formula.sh missing sw-netd in def install"
    );

    let expected_archives = [
        "sw-netd_darwin_arm64.tar.gz",
        "sw-netd_linux_amd64.tar.gz",
        "sw-netd_linux_arm64.tar.gz",
    ];
    for wf in [
        "somewhere-release.yml",
        "somewhere-canary.yml",
        "somewhere-promote.yml",
    ] {
        let text = read_rel(&root, &format!(".github/workflows/{wf}"));
        for archive in expected_archives {
            assert!(text.contains(archive), "{wf} missing {archive}");
        }
        if wf != "somewhere-promote.yml" {
            assert!(
                text.contains("sw-netd") && text.contains("version"),
                "{wf} missing sw-netd version verification"
            );
        }
    }
    for wf in [
        "somewhere-ci.yml",
        "somewhere-release.yml",
        "somewhere-canary.yml",
        "somewhere-fuzz.yml",
        "somewhere-vulncheck.yml",
        "somewhere-scorecard.yml",
    ] {
        let text = read_rel(&root, &format!(".github/workflows/{wf}"));
        assert_eq!(
            workflow_env_goprivate(&text).as_deref(),
            Some("github.com/fairly-certain/*"),
            "{wf} must set env.GOPRIVATE"
        );
    }
}

#[test]
fn bundle_role_conformance_matrix_parity() {
    let root = repo_root();
    let problems = check_bundle_role_matrix_parity(
        &read_rel(&root, ROLE_KINDS_FILE),
        &read_rel(&root, BUNDLE_MATRIX_FILE),
        &read_rel(&root, EXTENSIONS_MANIFEST_FILE),
    );
    assert!(
        problems.is_empty(),
        "bundle role conformance matrix parity errors:\n{}",
        problems.join("\n")
    );
}

#[test]
fn bundle_role_conformance_matrix_parity_rejects_dummy_role() {
    let kinds = r#"
pub const REGISTERED_ROLE_KINDS: &[&str] = &[
    "ticket_role",
    // "commented_role"
    "vpn_pack_role",
];
pub enum RoleKind { Ticket, VpnPack }
impl RoleKind {
    pub const ALL: [RoleKind; 2] = [RoleKind::Ticket, RoleKind::VpnPack];
    pub const fn manifest_key(self) -> &'static str {
        match self {
            RoleKind::Ticket => "ticket_role",
            RoleKind::VpnPack => "vpn_pack_role",
        }
    }
}
"#;
    let matrix = r#"
impl BundleSurface {
    pub const fn manifest_key(self) -> &'static str {
        match self {
            BundleSurface::Ticket => "ticket_role",
            BundleSurface::Compute => "provider",
        }
    }
}
pub const BUNDLE_CONFORMANCE_MATRIX: &[MatrixEntry] = &[
    exercised(BundleSurface::Ticket),
    exercised(BundleSurface::Compute),
    MatrixEntry {
        manifest_key: "vpn_pack_role",
        coverage: Coverage::Declarative { reason: "no [process] is called" },
    },
];
"#;
    let manifest = r#"
let has_role = m.provider.is_some()
    || crate::roles::RoleKind::ALL
        .into_iter()
        .any(|kind| kind.declared_by(self));
"#;
    assert!(check_bundle_role_matrix_parity(kinds, matrix, manifest).is_empty());

    let dummy = kinds
        .replace(
            "\"vpn_pack_role\",\n];",
            "\"vpn_pack_role\",\n    \"dummy_role\",\n];",
        )
        .replace(
            "[RoleKind::Ticket, RoleKind::VpnPack]",
            "[RoleKind::Ticket, RoleKind::VpnPack, RoleKind::Dummy]",
        )
        .replace(
            "RoleKind::VpnPack => \"vpn_pack_role\",",
            "RoleKind::VpnPack => \"vpn_pack_role\",\n            RoleKind::Dummy => \"dummy_role\",",
        );
    assert!(
        check_bundle_role_matrix_parity(&dummy, matrix, manifest)
            .iter()
            .any(|p| p.contains("has no BUNDLE_CONFORMANCE_MATRIX entry"))
    );
    assert!(
        check_bundle_role_matrix_parity(
            kinds,
            matrix,
            &manifest.replace("m.provider.is_some()", "self.dummy_role().is_some()")
        )
        .iter()
        .any(|p| p.contains("detects roles around the registry"))
    );
}

#[test]
fn wiring_check_scheduled_in_smoke_for_cross_lane_files() {
    let want_args = vec![
        "cargo",
        "test",
        "--locked",
        "-p",
        "sw-checks",
        "--test",
        "wiring_tests",
    ];
    for changed in [
        "tools/mk/go.mk",
        "tools/scripts/render-homebrew-formula.sh",
        ".github/workflows/somewhere-release.yml",
        "clients/assets/provision/guest/sw-android-emu.sh",
        "clients/cli-core/src/lib.rs",
        "providers/compute/docker/src/socket.rs",
        "providers/ingress/dns01-wildcard/package.json",
        "providers/network/vpn/package.json",
        "clients/ts/src/client.ts",
        "sdk/ts/provider-sdk/src/index.ts",
        "families/ingress/src/lib.rs",
        "daemon/swd/src/web_proxy/mod.rs",
        ROLE_KINDS_FILE,
        BUNDLE_MATRIX_FILE,
        EXTENSIONS_MANIFEST_FILE,
    ] {
        let plan = choose(
            Tier::Smoke,
            &Inputs {
                base: "main".into(),
                goos: "linux".into(),
                changed: vec![changed.to_owned()],
                tools: Tools {
                    ast_grep: "0.51.1".into(),
                    typos: "1.38.1".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let matched = plan.steps.iter().any(|s| s.args == want_args);
        assert!(
            matched,
            "expected Smoke plan for {changed} to schedule wiring_tests, got: {:?}",
            plan.steps.iter().map(|s| s.command()).collect::<Vec<_>>()
        );
    }
}

#[test]
fn rust_test_script_names_every_harness_less_and_doctest_crate() {
    let root = repo_root();
    let script = read_rel(&root, "tools/scripts/rust-test.sh");
    let mut named_harness = script_list_var(&script, "HARNESS_LESS");
    let mut named_doctest = script_list_var(&script, "DOCTEST_CRATES");
    named_harness.sort();
    named_doctest.sort();

    let workspace_toml: toml::Value =
        toml::from_str(&read_rel(&root, "Cargo.toml")).expect("parse Cargo.toml");
    let members = workspace_toml["workspace"]["members"]
        .as_array()
        .expect("workspace members");

    let mut found_harness = Vec::new();
    let mut found_doctest = Vec::new();
    for m in members {
        let dir = root.join(m.as_str().expect("member str"));
        let manifest = fs::read_to_string(dir.join("Cargo.toml")).expect("read member Cargo.toml");
        let parsed: toml::Value = toml::from_str(&manifest).expect("parse member Cargo.toml");
        let pkg = parsed["package"]["name"].as_str().expect("package name");
        for target in harness_less_targets(&manifest) {
            found_harness.push(format!("{pkg}::{target}"));
        }
        let has_lib = dir.join("src/lib.rs").is_file()
            || parsed
                .get("lib")
                .and_then(|l| l.get("path"))
                .and_then(toml::Value::as_str)
                .is_some();
        if has_lib && crate_has_doctests(&dir) {
            found_doctest.push(pkg.to_owned());
        }
    }
    found_harness.sort();
    found_doctest.sort();
    assert_eq!(
        found_harness, named_harness,
        "rust-test.sh HARNESS_LESS mismatch"
    );
    assert_eq!(
        found_doctest, named_doctest,
        "rust-test.sh DOCTEST_CRATES mismatch"
    );
}

#[test]
fn tiers_exec_their_binary_and_pre_push_runs_ast_grep() {
    let makefile = read_all_make_recipes(&repo_root());
    let lines: Vec<&str> = makefile.lines().collect();

    let idx = lines
        .iter()
        .position(|l| l.starts_with("smoke targeted:"))
        .expect("smoke targeted rule");
    let recipe: String = lines[idx + 1..]
        .iter()
        .take_while(|l| l.starts_with('\t'))
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        recipe.contains("exec \"$(TOOLS_CARGO_TARGET_DIR)/debug/sw-checks\" $@")
            || recipe.contains("exec tools/bin/sw-checks $@"),
        "smoke targeted recipe must exec sw-checks:\n{recipe}"
    );
    assert!(
        !recipe.contains("cargo run") && !recipe.contains("go run"),
        "smoke targeted recipe must not invoke cargo run / go run:\n{recipe}"
    );

    let pre_push = lines
        .iter()
        .find_map(|l| {
            let prereqs = l.strip_prefix("pre-push:")?;
            (!prereqs.contains('=')).then_some(prereqs)
        })
        .expect("pre-push rule");
    assert!(
        pre_push.split_whitespace().any(|p| p == "ast-grep"),
        "make pre-push must depend on ast-grep: {pre_push}"
    );
}

#[test]
fn release_arm64_native_build() {
    let root = repo_root();
    for channel in ["canary", "release"] {
        let wf = read_rel(&root, &format!(".github/workflows/somewhere-{channel}.yml"));
        assert!(
            wf.contains("runs-on: ${{ matrix.runner }}"),
            "{channel} must run on matrix.runner"
        );
        assert!(
            wf.contains("ubuntu-24.04-arm") || wf.contains("ubuntu-2404-arm"),
            "{channel} must include native linux/arm64 runner"
        );
        for want in [
            "guest_target=\"$(uname -m)-unknown-linux-musl\"",
            "target/$guest_target/dist/sw-guestd",
            "target/dist/sw-kind-docker",
            "--bin swd",
            "target/dist/${bin}",
        ] {
            assert!(wf.contains(want), "{channel} missing {want}");
        }
    }
}
