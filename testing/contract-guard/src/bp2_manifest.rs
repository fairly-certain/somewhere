//! BP2 manifest (`P6`) and metadata (`P5`) rule checks for `sw-contract-guard`.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

use crate::GuardError;
use crate::bp2_ast::scan_sw_metadata_literals;
use crate::model::{Finding, Severity};

const REQUIRED_ROLES: &[&str] = &[
    "compute",
    "network",
    "ingress",
    "ingress_actuator",
    "ticket",
    "code",
    "registry",
];
const RUST_META_DIRS: &[&str] = &[
    "daemon/bundle/src",
    "sdk/rust/src",
    "families/machines/src",
    "testing/provider-fake/src",
];
const TS_META_DIRS: &[&str] = &["clients/ts/src", "sdk/ts/provider-sdk/src"];
const RECOGNIZED_MANIFEST_KEYS: &[&str] = &[
    "bundle",
    "version",
    "publisher",
    "host_protocol",
    "platforms",
    "host",
    "provides",
    "requires",
    "optional",
    "configuration",
    "permissions",
    "network",
    "secrets",
    "devices",
    "limits",
    "destinations",
    "provider",
    "network_role",
    "ingress_role",
    "ticket_role",
    "code_role",
    "registry_role",
    "caps",
    "host_permissions",
    "config_schema",
    "views",
    "notifications",
    "required_host_features",
    "claim_types",
    "named_walks",
];

fn read_json(path: &Path) -> Result<Value, GuardError> {
    let text = std::fs::read_to_string(path).map_err(|source| GuardError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&text)
        .map_err(|e| GuardError::JsonParse(format!("{}: {e}", path.display())))
}

fn extract_lease_ttl_modes(path: &Path) -> Result<BTreeSet<String>, GuardError> {
    let text = std::fs::read_to_string(path).map_err(|source| GuardError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file = syn::parse_file(&text)
        .map_err(|e| GuardError::YamlParse(format!("{}: {e}", path.display())))?;
    let mut modes = BTreeSet::new();
    for item in &file.items {
        let syn::Item::Fn(f) = item else { continue };
        if f.sig.ident != "resolve_lease_expiry" {
            continue;
        }
        for stmt in &f.block.stmts {
            let syn::Stmt::Local(local) = stmt else {
                continue;
            };
            let Some(init) = &local.init else { continue };
            let syn::Expr::Match(m) = init.expr.as_ref() else {
                continue;
            };
            for arm in &m.arms {
                let syn::Pat::Guard(g) = &arm.pat else {
                    continue;
                };
                if let syn::Expr::Binary(b) = g.guard.as_ref()
                    && matches!(b.op, syn::BinOp::Eq(_))
                    && let syn::Expr::Lit(l) = b.right.as_ref()
                    && let syn::Lit::Str(s) = &l.lit
                {
                    modes.insert(s.value());
                }
            }
        }
    }
    Ok(modes)
}

fn check_metadata_values(
    root: &Path,
    meta_val: &Value,
    findings: &mut Vec<Finding>,
) -> Result<(), GuardError> {
    let Some(keys) = meta_val.get("keys").and_then(Value::as_array) else {
        return Ok(());
    };
    let lease_rs = root.join("families/machines/src/idle/lease.rs");
    let runtime_ttl_modes = if lease_rs.is_file() {
        Some(extract_lease_ttl_modes(&lease_rs)?)
    } else {
        None
    };
    for entry in keys {
        let Some(key) = entry.get("key").and_then(Value::as_str) else {
            continue;
        };
        let Some(vals) = entry.get("values").and_then(Value::as_array) else {
            continue;
        };
        let mut seen = BTreeSet::new();
        for v in vals {
            match v.as_str() {
                Some(s) if !s.is_empty() && seen.insert(s.to_owned()) => {}
                _ => findings.push(Finding::new(
                    "P5",
                    "bp2-metadata-keys-closed",
                    Severity::Error,
                    "contract/bp2/metadata.json",
                    format!("{key}.values must contain unique non-empty strings"),
                )),
            }
        }
        if seen.is_empty() {
            findings.push(Finding::new(
                "P5",
                "bp2-metadata-keys-closed",
                Severity::Error,
                "contract/bp2/metadata.json",
                format!("{key}.values must not be empty"),
            ));
        }
        if key == "sw.ttl_mode"
            && let Some(expected) = &runtime_ttl_modes
            && !expected.is_empty()
            && seen != *expected
        {
            findings.push(Finding::new(
                "P5",
                "bp2-metadata-keys-closed",
                Severity::Error,
                "contract/bp2/metadata.json",
                format!(
                    "sw.ttl_mode values {seen:?} diverge from lease.rs runtime values {expected:?}"
                ),
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_p5(
    root: &Path,
    bp2_dir: &Path,
    findings: &mut Vec<Finding>,
) -> Result<(), GuardError> {
    let meta_val = read_json(&bp2_dir.join("metadata.json"))?;
    check_metadata_values(root, &meta_val, findings)?;
    let allowed: BTreeSet<String> = meta_val
        .get("keys")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.get("key").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if allowed.contains("sw.ttl") {
        findings.push(Finding::new(
            "P5",
            "bp2-metadata-keys-closed",
            Severity::Error,
            "contract/bp2/metadata.json",
            "bare \"sw.ttl\" is forbidden; use \"sw.ttl_seconds\"",
        ));
    }
    for (file, key) in scan_sw_metadata_literals(root, RUST_META_DIRS, TS_META_DIRS)? {
        if key == "sw.ttl" {
            findings.push(Finding::new(
                "P5",
                "bp2-metadata-keys-closed",
                Severity::Error,
                file,
                "bare \"sw.ttl\" literal is forbidden; use \"sw.ttl_seconds\"",
            ));
        } else if !allowed.contains(&key) {
            findings.push(Finding::new(
                "P5",
                "bp2-metadata-keys-closed",
                Severity::Error,
                file,
                format!("metadata key {key:?} is not listed in contract/bp2/metadata.json"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_p6(bp2_dir: &Path, findings: &mut Vec<Finding>) -> Result<(), GuardError> {
    let doc = read_json(&bp2_dir.join("manifest.json"))?;
    let schemas = doc
        .get("schemas")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let Some(manifests) = doc.get("manifests").and_then(Value::as_object) else {
        findings.push(Finding::new(
            "P6",
            "bp2-manifest-round-trip",
            Severity::Error,
            "contract/bp2/manifest.json",
            "missing 'manifests' object",
        ));
        return Ok(());
    };
    let recognized: BTreeSet<&str> = RECOGNIZED_MANIFEST_KEYS.iter().copied().collect();
    for role in REQUIRED_ROLES {
        let Some(m) = manifests.get(*role).and_then(Value::as_object) else {
            findings.push(Finding::new(
                "P6",
                "bp2-manifest-round-trip",
                Severity::Error,
                "contract/bp2/manifest.json",
                format!("missing canonical manifest for role {role:?}"),
            ));
            continue;
        };
        for key in m.keys() {
            if !recognized.contains(key.as_str()) {
                findings.push(Finding::new(
                    "P6",
                    "bp2-manifest-round-trip",
                    Severity::Error,
                    format!("contract/bp2/manifest.json#{role}"),
                    format!("unrecognized manifest key {key:?}"),
                ));
            }
        }
        let hp = m.get("host_protocol").and_then(Value::as_object);
        let min = hp.and_then(|o| o.get("min")).and_then(Value::as_i64);
        let max = hp.and_then(|o| o.get("max")).and_then(Value::as_i64);
        if !matches!((min, max), (Some(a), Some(b)) if (1..=2).contains(&a) && (1..=2).contains(&b) && a <= b)
        {
            findings.push(Finding::new(
                "P6",
                "bp2-manifest-round-trip",
                Severity::Error,
                format!("contract/bp2/manifest.json#{role}"),
                "host_protocol must be within 1..=2 with min <= max",
            ));
        }
        if m.get("secrets")
            .and_then(Value::as_array)
            .is_some_and(|s| !s.is_empty())
        {
            findings.push(Finding::new(
                "P6",
                "bp2-manifest-round-trip",
                Severity::Error,
                format!("contract/bp2/manifest.json#{role}"),
                "manifest must not declare secrets",
            ));
        }
        let cfg_digest = m.get("configuration").and_then(Value::as_str).unwrap_or("");
        match schemas.get(cfg_digest) {
            Some(schema_val) => {
                let actual = sw_digest::digest::<sw_digest::Schema>(&schema_val.to_string())
                    .map_err(|e| GuardError::Canonical(e.to_string()))?
                    .to_string();
                if actual != cfg_digest {
                    findings.push(Finding::new(
                        "P6",
                        "bp2-manifest-round-trip",
                        Severity::Error,
                        format!("contract/bp2/manifest.json#{role}"),
                        format!(
                            "configuration schema digest mismatch: declared {cfg_digest}, computed {actual}"
                        ),
                    ));
                }
            }
            None => findings.push(Finding::new(
                "P6",
                "bp2-manifest-round-trip",
                Severity::Error,
                format!("contract/bp2/manifest.json#{role}"),
                format!("configuration schema {cfg_digest:?} missing from schemas map"),
            )),
        }
        let caps: BTreeSet<&str> = m
            .get("caps")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if *role == "compute" && (!m.contains_key("provider") || caps.contains("ingress_actuator"))
        {
            findings.push(Finding::new(
                "P6",
                "bp2-manifest-round-trip",
                Severity::Error,
                "contract/bp2/manifest.json#compute",
                "compute manifest must carry provider and must not declare ingress_actuator",
            ));
        }
        if *role == "ingress_actuator"
            && (m.contains_key("provider") || !caps.contains("ingress_actuator"))
        {
            findings.push(Finding::new(
                "P6",
                "bp2-manifest-round-trip",
                Severity::Error,
                "contract/bp2/manifest.json#ingress_actuator",
                "ingress_actuator manifest must declare ingress_actuator cap without provider",
            ));
        }
    }
    Ok(())
}
