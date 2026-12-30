//! C6: transitive closure check over `boundary.toml` `[allowed]` for `sw-client-*` crates.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use serde::Deserialize;

use crate::GuardError;
use crate::model::{Finding, Severity};

/// Rules evaluated by the boundary transitive-closure checker.
pub const RULES: &[&str] = &["C6"];

const FORBIDDEN_EXACT: &[&str] = &[
    "sw-kernel",
    "sw-kernel-types",
    "sw-core",
    "sw-compose",
    "sw-policy",
    "sw-extensions",
    "sw-federation",
    "sw-transport",
];

#[derive(Debug, Deserialize)]
struct BoundaryFile {
    #[serde(default)]
    allowed: BTreeMap<String, Vec<String>>,
}

/// Parses `root/boundary.toml` and verifies no `sw-client-*` crate transitively reaches
/// kernel, core, compose, policy, extensions, federation, transport, family, or provider crates.
pub fn check(root: &Path) -> Result<Vec<Finding>, GuardError> {
    let boundary_path = root.join("boundary.toml");
    let text = std::fs::read_to_string(&boundary_path).map_err(|source| GuardError::Io {
        path: boundary_path.clone(),
        source,
    })?;
    let parsed: BoundaryFile =
        toml::from_str(&text).map_err(|e| GuardError::TomlParse(e.to_string()))?;

    let mut findings = Vec::new();
    let clients: Vec<&str> = parsed
        .allowed
        .keys()
        .map(String::as_str)
        .filter(|name| name.starts_with("sw-client-"))
        .collect();

    if clients.is_empty() {
        findings.push(Finding::new(
            "C6",
            "client-transitive-closure",
            Severity::Error,
            "boundary.toml",
            "no sw-client-* crate found in [allowed]; check would be vacuous",
        ));
        return Ok(findings);
    }

    for client in clients {
        if let Some(path) = find_forbidden_path(&parsed.allowed, client) {
            let chain = path.join(" -> ");
            let target = path.last().map(String::as_str).unwrap_or("<unknown>");
            findings.push(Finding::new(
                "C6",
                "client-transitive-closure",
                Severity::Error,
                "boundary.toml",
                format!("{client} transitively reaches forbidden crate {target} via {chain}"),
            ));
        }
    }

    Ok(findings)
}

fn is_forbidden(name: &str) -> bool {
    FORBIDDEN_EXACT.contains(&name)
        || name.starts_with("sw-family-")
        || name.starts_with("sw-provider-")
}

fn find_forbidden_path(
    allowed: &BTreeMap<String, Vec<String>>,
    start: &str,
) -> Option<Vec<String>> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start.to_owned());
    queue.push_back(vec![start.to_owned()]);

    while let Some(path) = queue.pop_front() {
        let Some(current) = path.last() else {
            continue;
        };
        let Some(deps) = allowed.get(current) else {
            continue;
        };
        let mut sorted_deps = deps.clone();
        sorted_deps.sort();
        for dep in sorted_deps {
            if is_forbidden(&dep) {
                let mut hit = path.clone();
                hit.push(dep);
                return Some(hit);
            }
            if visited.insert(dep.clone()) {
                let mut next = path.clone();
                next.push(dep);
                queue.push_back(next);
            }
        }
    }

    None
}
