//! Parser for `cargo metadata --format-version 1 --no-deps`.

use std::path::Path;

use serde::Deserialize;

use crate::ChecksError;
use crate::tier::{Crate, TestTarget};

#[derive(Debug, Deserialize)]
struct RawMetadata {
    packages: Vec<RawPackage>,
    #[serde(default)]
    target_directory: String,
}

#[derive(Debug, Deserialize)]
struct RawPackage {
    name: String,
    manifest_path: String,
    #[serde(default)]
    dependencies: Vec<RawDep>,
    #[serde(default)]
    targets: Vec<RawTarget>,
    #[serde(default)]
    features: std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RawDep {
    name: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawTarget {
    name: String,
    #[serde(default)]
    kind: Vec<String>,
    src_path: String,
    #[serde(default, rename = "required-features")]
    required_features: Vec<String>,
}

/// Parses workspace members and `target_directory` from `cargo metadata --format-version 1 --no-deps`.
pub fn parse_metadata_with_target(
    root: &Path,
    data: &[u8],
) -> Result<(Vec<Crate>, String), ChecksError> {
    let meta: RawMetadata = serde_json::from_slice(data)
        .map_err(|e| ChecksError::Message(format!("cargo metadata: {e}")))?;
    let mut out = Vec::with_capacity(meta.packages.len());
    for p in meta.packages {
        let manifest_dir = Path::new(&p.manifest_path).parent().ok_or_else(|| {
            ChecksError::Message(format!("invalid manifest path: {}", p.manifest_path))
        })?;
        let dir = relative_slash(root, manifest_dir);
        let mut deps = Vec::new();
        let mut dev_deps = Vec::new();
        for d in p.dependencies {
            if d.path.as_deref().unwrap_or("").is_empty() {
                continue;
            }
            if d.kind.as_deref() == Some("dev") {
                dev_deps.push(d.name);
            } else {
                deps.push(d.name);
            }
        }
        let mut lib = false;
        let mut tests = Vec::new();
        for t in p.targets {
            for k in &t.kind {
                if k == "lib" || k == "rlib" {
                    lib = true;
                }
                if k == "test" {
                    tests.push(TestTarget {
                        name: t.name.clone(),
                        path: relative_slash(root, Path::new(&t.src_path)),
                        required_features: t.required_features.clone(),
                    });
                }
            }
        }
        tests.sort_by(|a, b| a.name.cmp(&b.name));
        let features: Vec<String> = p.features.into_keys().filter(|f| f != "default").collect();
        out.push(Crate {
            name: p.name,
            dir,
            deps,
            dev_deps,
            lib,
            features,
            tests,
        });
    }
    Ok((out, meta.target_directory))
}

/// Parses workspace members from `cargo metadata --format-version 1 --no-deps`.
pub fn parse_metadata(root: &Path, data: &[u8]) -> Result<Vec<Crate>, ChecksError> {
    parse_metadata_with_target(root, data).map(|(crates, _)| crates)
}

pub(crate) fn relative_slash(base: &Path, target: &Path) -> String {
    if let Ok(rel) = target.strip_prefix(base) {
        return rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
    }
    // Fallback for canonicalised or relative mismatches.
    let base_parts: Vec<_> = base.components().collect();
    let target_parts: Vec<_> = target.components().collect();
    let common = base_parts
        .iter()
        .zip(target_parts.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut parts = Vec::new();
    for _ in common..base_parts.len() {
        parts.push("..".to_owned());
    }
    for c in &target_parts[common..] {
        parts.push(c.as_os_str().to_string_lossy().into_owned());
    }
    parts.join("/")
}
