//! GitHub Actions CI scope (`code=` and `mac=`).

use std::collections::{BTreeMap, BTreeSet};

use crate::classify::crate_of;
use crate::targets::FIXTURES;
use crate::tier::{Crate, Inputs};

/// CI scope decided by `sw-checks --plan --outputs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CIScope {
    /// Whether code jobs should run.
    pub code: bool,
    /// Whether the macOS leg should run.
    pub mac: bool,
    /// Human-readable reasons printed on stdout with `ci: ` prefix.
    pub why: Vec<String>,
}

/// Crates with macOS-specific cfg blocks.
pub const MAC_CRATES: &[&str] = &[
    "boundary-drill",
    "sw-client-cli",
    "sw-client-cli-admin",
    "sw-client-cli-compute",
    "sw-client-cli-core",
    "sw-client-cli-updater",
    "sw-client-cli-workspace",
    "sw-extensions",
    "sw-family-accounts",
    "sw-family-secrets",
    "sw-federation",
    "sw-provider-apple",
    "sw-scorecard",
    "swd",
];

fn code_path(p: &str) -> bool {
    if p.starts_with("clients/cli/pkg/assets/")
        || p.starts_with("clients/web/")
        || p.starts_with(".agents/")
        || (p.starts_with(FIXTURES) && p.as_bytes().get(FIXTURES.len()) == Some(&b'/'))
    {
        return true;
    }
    if p.starts_with("docs/") || p.ends_with(".md") {
        return false;
    }
    true
}

/// Computes the CI scope for `in_data.changed`.
pub fn choose_ci(in_data: &Inputs<'_>) -> CIScope {
    let mut mac: BTreeSet<String> = MAC_CRATES.iter().map(|s| (*s).to_owned()).collect();
    mac.extend(closure_of(&in_data.crates, &["sw-client-core"]));

    let mut crates = in_data.crates.clone();
    crates.sort_by_key(|a| std::cmp::Reverse(a.dir.len()));

    let mut scope = CIScope {
        code: false,
        mac: false,
        why: Vec::new(),
    };
    let mut code_why = Vec::new();
    let mut mac_why = Vec::new();
    for file in &in_data.changed {
        let is_code = code_path(file);
        if is_code {
            scope.code = true;
            code_why.push(file.clone());
        }
        let crate_name = crate_of(&crates, file);
        if is_code && (crate_name.is_empty() || mac.contains(crate_name)) {
            scope.mac = true;
            mac_why.push(file.clone());
        }
    }
    if scope.code {
        scope.why.push(format!("code=true: {}", brief(&code_why)));
    } else {
        scope.why.push("code=false: documents only".to_owned());
    }
    if scope.mac {
        scope.why.push(format!("mac=true: {}", brief(&mac_why)));
    } else {
        scope
            .why
            .push("mac=false: documents, or Rust crates with no code for macOS, only".to_owned());
    }
    scope
}

fn brief(paths: &[String]) -> String {
    if paths.len() <= 5 {
        paths.join(", ")
    } else {
        format!("{}, and {} more", paths[..5].join(", "), paths.len() - 5)
    }
}

/// Returns `roots` and all workspace crates they transitively depend on to build.
pub(crate) fn closure_of(crates: &[Crate], roots: &[&str]) -> BTreeSet<String> {
    let deps: BTreeMap<&str, &[String]> = crates
        .iter()
        .map(|c| (c.name.as_str(), c.deps.as_slice()))
        .collect();
    let mut out = BTreeSet::new();
    let mut stack = Vec::new();
    for root in roots {
        if deps.contains_key(root) && out.insert((*root).to_owned()) {
            stack.push(*root);
        }
    }
    while let Some(cur) = stack.pop() {
        if let Some(list) = deps.get(cur) {
            for dep in *list {
                if out.insert(dep.clone()) {
                    stack.push(dep.as_str());
                }
            }
        }
    }
    out
}
