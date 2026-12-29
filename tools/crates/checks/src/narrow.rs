//! Narrowings for `targeted`: `tests/`-only dep-info analysis and `Cargo.lock` resolve reachability.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::SystemTime;

use serde::Deserialize;

use crate::ChecksError;
use crate::ci::closure_of;
use crate::suites::FORGED_RUST_RUNS;
use crate::tier::{Crate, Group, Inputs, Planner, Step, listed, rust_test_command};

/// Crate containing the crash-sweep integration test.
pub const SWEEP_CRATE: &str = "sw-scenario";
/// Roots whose binaries the kill gate and `swd-rust` execute.
pub const GATE_ROOTS: &[&str] = &["swd", "sw-provider-docker", "sw-broker"];
/// Crates whose code or tests the crash-sweep binaries build from.
pub const SWEEP_CRATES: &[&str] = &[
    SWEEP_CRATE,
    "sw-kernel",
    "sw-kernel-types",
    "sw-policy",
    "sw-store",
    "sw-power-loss",
    "sw-provider-fake",
];

/// Cargo dep-info snapshot for `tests/`-only narrowing.
#[derive(Debug, Clone, Default)]
pub struct DepInfo {
    /// Maps `"package/unit"` to concatenated `.d` file contents.
    pub units: BTreeMap<String, String>,
    /// Newest `.d` file mtime per unit.
    pub built: BTreeMap<String, SystemTime>,
    /// Newest manifest / build script / `src/` mtime per crate.
    pub sources: BTreeMap<String, SystemTime>,
}

/// Converts a Cargo target name to its unit name (`-` -> `_`).
pub fn unit_name(target: &str) -> String {
    target.replace('-', "_")
}

/// Returns `roots`, their dev-dependencies, and all transitive normal dependencies thereof.
pub fn with_dev(crates: &[Crate], roots: &[&str]) -> BTreeSet<String> {
    let by_name: BTreeMap<&str, &Crate> = crates.iter().map(|c| (c.name.as_str(), c)).collect();
    let mut start: Vec<&str> = roots.to_vec();
    for root in roots {
        if let Some(c) = by_name.get(root) {
            for dep in &c.dev_deps {
                start.push(dep.as_str());
            }
        }
    }
    closure_of(crates, &start)
}

/// Reports whether `files` are confined to `crate_info.dir/tests/` and Cargo dep-info proves
/// no other unit reads from that directory.
pub(crate) fn tests_only(
    in_data: &Inputs<'_>,
    crate_info: &Crate,
    files: &[String],
) -> (bool, String) {
    let folder = format!("{}/tests/", crate_info.dir);
    if files.iter().any(|f| !f.starts_with(&folder)) {
        return (false, String::new());
    }
    if files.is_empty() || crate_info.name == SWEEP_CRATE {
        return (false, String::new());
    }
    let Some(dep_info) = in_data.dep_info.as_ref() else {
        return (
            false,
            "no dep-info under target/debug/build shows what builds from it".to_owned(),
        );
    };
    if dep_info.units.is_empty() {
        return (
            false,
            "no dep-info under target/debug/build shows what builds from it".to_owned(),
        );
    }
    let mut roots: Vec<&str> = Vec::with_capacity(1 + GATE_ROOTS.len());
    roots.push(SWEEP_CRATE);
    roots.extend_from_slice(GATE_ROOTS);
    let needed = with_dev(&in_data.crates, &roots);

    let mut units = vec![format!("{SWEEP_CRATE}/sweep")];
    for c in &in_data.crates {
        if !needed.contains(&c.name) {
            continue;
        }
        if c.lib {
            units.push(format!("{}/{}", c.name, unit_name(&c.name)));
        }
        for tt in &c.tests {
            if tt.required_features.is_empty() {
                units.push(format!("{}/{}", c.name, unit_name(&tt.name)));
            }
        }
    }
    let mut missing = Vec::new();
    let mut stale = Vec::new();
    for u in &units {
        if !dep_info.units.contains_key(u) {
            missing.push(u.clone());
        } else if let Some((crate_name, _)) = u.split_once('/')
            && let (Some(built_t), Some(src_t)) =
                (dep_info.built.get(u), dep_info.sources.get(crate_name))
            && built_t < src_t
        {
            stale.push(u.clone());
        }
    }
    if !missing.is_empty() {
        missing.sort();
        return (
            false,
            format!(
                "no dep-info for {}, so nothing shows what they build from",
                listed(&missing)
            ),
        );
    }
    if !stale.is_empty() {
        stale.sort();
        return (
            false,
            format!(
                "the dep-info of {} is older than its crate's newest manifest, build script or src/ file",
                listed(&stale)
            ),
        );
    }
    let mut own = BTreeSet::new();
    for t in &crate_info.tests {
        own.insert(format!("{}/{}", crate_info.name, unit_name(&t.name)));
    }
    let mark = format!("/{folder}");
    for (unit, text) in &dep_info.units {
        if !own.contains(unit) && text.contains(&mark) {
            return (
                false,
                format!("the dep-info of {unit} names a file under {folder}"),
            );
        }
    }
    (true, String::new())
}

/// Parsed `Cargo.lock` diff and full feature/platform resolve graph.
#[derive(Debug, Clone, Default)]
pub struct LockChange {
    /// Changed package keys formatted as `"name version source"`.
    pub changed: Vec<String>,
    /// Dependency adjacency list from `cargo metadata --all-features`.
    pub graph: BTreeMap<String, Vec<LockDep>>,
    /// Workspace member name -> package key.
    pub members: BTreeMap<String, String>,
}

/// One dependency edge in the resolved graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockDep {
    /// Target package key.
    pub pkg: String,
    /// Normal dependency edge.
    pub normal: bool,
    /// Development dependency edge.
    pub dev: bool,
    /// Build dependency edge.
    pub bld: bool,
}

/// Canonical package key matching Go's `lockKey`.
pub fn lock_key(name: &str, version: &str, source: &str) -> String {
    format!("{name} {version} {source}")
}

#[derive(Debug, Deserialize)]
struct LockFile {
    #[serde(default)]
    version: i64,
    #[serde(default)]
    package: Vec<LockEntry>,
}

#[derive(Debug, Deserialize)]
struct LockEntry {
    name: String,
    version: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    checksum: String,
    #[serde(default)]
    dependencies: Vec<String>,
}

fn parse_lock_map(text: &str) -> Result<(i64, BTreeMap<String, String>), String> {
    let lock: LockFile = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut out = BTreeMap::new();
    for p in lock.package {
        let mut deps = p.dependencies;
        deps.sort();
        out.insert(
            lock_key(&p.name, &p.version, &p.source),
            format!("{}\n{}", p.checksum, deps.join("\n")),
        );
    }
    Ok((lock.version, out))
}

/// Returns sorted package keys that are new or changed between `base` and `now`.
pub fn diff_lock(base: &str, now: &str) -> Result<Vec<String>, ChecksError> {
    let (bv, b) = parse_lock_map(base)
        .map_err(|e| ChecksError::Message(format!("the base's Cargo.lock: {e}")))?;
    let (nv, n) = parse_lock_map(now)
        .map_err(|e| ChecksError::Message(format!("the checkout's Cargo.lock: {e}")))?;
    if bv != nv {
        return Err(ChecksError::Message(format!(
            "the lock file's version changed from {bv} to {nv}"
        )));
    }
    let mut changed: Vec<String> = n
        .into_iter()
        .filter_map(|(k, v)| match b.get(&k) {
            Some(old) if old == &v => None,
            _ => Some(k),
        })
        .collect();
    changed.sort();
    Ok(changed)
}

#[derive(Debug, Deserialize)]
struct ResolveMetadata {
    packages: Vec<ResolvePackage>,
    workspace_members: Vec<String>,
    resolve: Option<ResolveSection>,
}

#[derive(Debug, Deserialize)]
struct ResolvePackage {
    id: String,
    name: String,
    version: String,
    source: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ResolveSection {
    nodes: Vec<ResolveNode>,
}

#[derive(Debug, Deserialize)]
struct ResolveNode {
    id: String,
    #[serde(default)]
    deps: Vec<ResolveDep>,
}

#[derive(Debug, Deserialize)]
struct ResolveDep {
    pkg: String,
    #[serde(default)]
    dep_kinds: Vec<ResolveDepKind>,
}

#[derive(Debug, Deserialize)]
struct ResolveDepKind {
    kind: Option<String>,
}

/// Dependency adjacency list from `cargo metadata --all-features`.
pub type ResolveGraph = BTreeMap<String, Vec<LockDep>>;
/// Workspace member name -> package key map.
pub type ResolveMembers = BTreeMap<String, String>;

/// Parses the dependency graph and workspace members from `cargo metadata --format-version 1 --all-features`.
pub fn parse_resolve(data: &[u8]) -> Result<(ResolveGraph, ResolveMembers), ChecksError> {
    let meta: ResolveMetadata = serde_json::from_slice(data)
        .map_err(|e| ChecksError::Message(format!("cargo metadata: {e}")))?;
    let resolve = meta
        .resolve
        .ok_or_else(|| ChecksError::Message("cargo metadata: no resolve".to_owned()))?;
    let mut key_by_id = BTreeMap::new();
    let mut name_by_id = BTreeMap::new();
    for p in meta.packages {
        let source = p.source.as_deref().unwrap_or("");
        key_by_id.insert(p.id.clone(), lock_key(&p.name, &p.version, source));
        name_by_id.insert(p.id, p.name);
    }
    let mut members = BTreeMap::new();
    for id in meta.workspace_members {
        if let (Some(name), Some(key)) = (name_by_id.get(&id), key_by_id.get(&id)) {
            members.insert(name.clone(), key.clone());
        }
    }
    let mut graph = BTreeMap::new();
    for node in resolve.nodes {
        let mut deps = Vec::with_capacity(node.deps.len());
        for d in node.deps {
            let mut edge = LockDep {
                pkg: key_by_id.get(&d.pkg).cloned().unwrap_or_default(),
                normal: false,
                dev: false,
                bld: false,
            };
            for k in d.dep_kinds {
                match k.kind.as_deref() {
                    None => edge.normal = true,
                    Some("dev") => edge.dev = true,
                    Some(_) => edge.bld = true,
                }
            }
            deps.push(edge);
        }
        if let Some(node_key) = key_by_id.get(&node.id) {
            graph.insert(node_key.clone(), deps);
        }
    }
    Ok((graph, members))
}

impl LockChange {
    pub(crate) fn reaches(&self, member: &str, dev: bool) -> bool {
        let Some(root) = self.members.get(member) else {
            return true;
        };
        let changed: BTreeSet<&str> = self.changed.iter().map(String::as_str).collect();
        let mut seen = BTreeSet::new();
        seen.insert(root.as_str());
        let mut queue = VecDeque::new();
        queue.push_back(root.as_str());
        while let Some(pkg) = queue.pop_front() {
            if changed.contains(pkg) {
                return true;
            }
            if let Some(edges) = self.graph.get(pkg) {
                for d in edges {
                    let built = d.normal || d.bld || (dev && pkg == root.as_str() && d.dev);
                    if !built || !seen.insert(d.pkg.as_str()) {
                        continue;
                    }
                    queue.push_back(d.pkg.as_str());
                }
            }
        }
        false
    }
}

pub(crate) fn lock_reach(
    b: &mut Planner,
    in_data: &Inputs<'_>,
    sweep_all: &mut bool,
    kill_all: &mut bool,
    gates: &mut bool,
    why: &mut Vec<String>,
) {
    let Some(lock) = in_data.lock.as_ref() else {
        return;
    };
    let mut tested: Vec<String> = in_data
        .crates
        .iter()
        .filter(|c| lock.reaches(&c.name, true))
        .map(|c| c.name.clone())
        .collect();
    tested.sort();
    b.say(format!(
        "Cargo.lock alone changed: {} packages differ from the base's ({}); by the resolve of cargo metadata --all-features, they reach the builds or tests of {}",
        lock.changed.len(),
        listed(&lock.changed),
        listed(&tested),
    ));
    if !tested.is_empty() {
        let refs: Vec<&str> = tested.iter().map(String::as_str).collect();
        b.add(Step {
            group: Group::Rust,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "the tests of the crates the changed packages reach".to_owned(),
            args: rust_test_command(&refs, &[], &[]),
        });
    }
    let reaches_any = |roots: &[&str]| -> bool {
        roots
            .iter()
            .any(|root| in_data.crates.iter().any(|c| c.name == *root) && lock.reaches(root, true))
    };
    let forged_rust: Vec<&str> = FORGED_RUST_RUNS.iter().map(|r| r.crate_name).collect();
    if reaches_any(SWEEP_CRATES) {
        *sweep_all = true;
        why.push("Cargo.lock".to_owned());
    } else {
        let names: Vec<String> = SWEEP_CRATES.iter().map(|s| (*s).to_owned()).collect();
        b.say(format!(
            "Sweep: not run for Cargo.lock: no changed package is in the build or tests of {}",
            listed(&names)
        ));
    }
    if reaches_any(GATE_ROOTS) {
        *kill_all = true;
    }
    *gates = *gates || reaches_any(GATE_ROOTS) || reaches_any(&forged_rust);
}

/// Reports whether any changed path lies under a workspace crate's `tests/` directory.
pub fn tests_changed(crates: &[Crate], changed: &[String]) -> bool {
    changed.iter().any(|f| {
        crates
            .iter()
            .any(|c| f.starts_with(&format!("{}/tests/", c.dir)))
    })
}
