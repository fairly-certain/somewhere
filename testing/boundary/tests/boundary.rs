//! The workspace dependency check (rust-workspace.md, "The rules the boundary check
//! enforces"), over `cargo metadata`, the member manifests and `boundary.toml`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

/// `boundary.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Boundary {
    /// Rule 1: each member and the workspace crates it may depend on.
    allowed: BTreeMap<String, BTreeSet<String>>,
    runtime_free: RuntimeFree,
    composition: Composition,
    core: Core,
    #[serde(default)]
    lint_overrides: BTreeMap<String, LintOverride>,
    #[serde(default)]
    extra_lints: BTreeMap<String, ExtraLints>,
    file_size: FileSize,
    api_listing: ApiListing,
    #[serde(default)]
    forks_guard: ForksGuard,
    /// The fan-in ratchet: each crate and the number of `[allowed]` rows that may name it.
    #[serde(default)]
    fan_in: BTreeMap<String, usize>,
    /// The single-owner ratchet: each function and the file, from the repository root, that
    /// defines it.
    #[serde(default)]
    single_owner: BTreeMap<String, String>,
    /// The copies that predate their owner, by file and function, each with its reason.
    #[serde(default)]
    single_owner_exceptions: BTreeMap<String, BTreeMap<String, String>>,
}

/// Cross-crate FORKS spawn ratchet covering `swd` and extracted in-process host crates.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForksGuard {
    #[serde(default)]
    crates: BTreeSet<String>,
}

/// Rule 13: the crates whose public API tests/api.rs lists.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiListing {
    crates: BTreeSet<String>,
}

/// A crate whose root denies more lints than the workspace's in code that is not a test.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtraLints {
    lints: BTreeSet<String>,
    reason: String,
}

/// Rule 12: the per-file size limit for every member, and the files allowed past it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSize {
    max_file_lines: usize,
    /// How far a listed file may fall below its limit before the limit must be lowered.
    slack: usize,
    /// Generated files, by path from the repository root, each with its reason.
    #[serde(default)]
    generated: BTreeMap<String, String>,
    /// Files over the limit, by path from the repository root.
    #[serde(default)]
    exceptions: BTreeMap<String, FileLimit>,
}

/// Rule 6: the composition roots, and the crates allowed a provider or family as a normal
/// dependency anyway, each with its reason.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Composition {
    roots: BTreeSet<String>,
    #[serde(default)]
    exceptions: BTreeMap<String, String>,
}

/// Rules 3 and 10: what core may not reach, and its size limits.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Core {
    #[serde(rename = "crate")]
    name: String,
    unreachable: BTreeSet<String>,
    max_lines: usize,
    max_file_lines: usize,
    #[serde(default)]
    exceptions: BTreeMap<String, FileLimit>,
}

/// A file allowed past the per-file limit.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileLimit {
    limit: usize,
    reason: String,
}

/// A provider or capability family crate, which only a composition root registers.
fn registers(name: &str) -> bool {
    name.starts_with("sw-provider-") || name.starts_with("sw-family-")
}

/// Rule 2.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeFree {
    crates: BTreeSet<String>,
    runtimes: BTreeSet<String>,
}

/// A member whose lint table is its own: the workspace's with these lints changed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LintOverride {
    /// `<tool>.<lint>` to its level, such as `rust.unsafe_code = "deny"`.
    lints: BTreeMap<String, String>,
    reason: String,
}

/// The parts of `cargo metadata --format-version 1` the rules read.
#[derive(Debug, Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    workspace_members: Vec<String>,
    resolve: Resolve,
}

#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    id: String,
    manifest_path: PathBuf,
    dependencies: Vec<Dependency>,
    targets: Vec<Target>,
}

#[derive(Debug, Deserialize)]
struct Dependency {
    name: String,
    kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Target {
    kind: Vec<String>,
    src_path: PathBuf,
}

/// The target kinds whose source file is a crate root that clippy lints as non-test code.
const ROOT_KINDS: [&str; 7] = [
    "lib",
    "rlib",
    "dylib",
    "cdylib",
    "staticlib",
    "proc-macro",
    "bin",
];

/// The crate roots of `package`: the source files of its library and binary targets.
fn crate_roots(package: &Package) -> BTreeSet<&Path> {
    package
        .targets
        .iter()
        .filter(|t| t.kind.iter().any(|k| ROOT_KINDS.contains(&k.as_str())))
        .map(|t| t.src_path.as_path())
        .collect()
}

#[derive(Debug, Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Debug, Deserialize)]
struct Node {
    id: String,
    deps: Vec<NodeDep>,
}

#[derive(Debug, Deserialize)]
struct NodeDep {
    pkg: String,
    dep_kinds: Vec<DepKind>,
}

#[derive(Debug, Deserialize)]
struct DepKind {
    kind: Option<String>,
}

/// Everything one run reads.
#[derive(Debug)]
struct Workspace {
    root: PathBuf,
    boundary: Boundary,
    metadata: Metadata,
}

impl Workspace {
    fn load() -> Result<Self> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let root = root.canonicalize().context("the repository root")?;
        let text =
            std::fs::read_to_string(root.join("boundary.toml")).context("reading boundary.toml")?;
        let boundary: Boundary = toml::from_str(&text).context("parsing boundary.toml")?;
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let output = Command::new(cargo)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--locked",
                "--manifest-path",
            ])
            .arg(root.join("Cargo.toml"))
            .output()
            .context("running cargo metadata")?;
        ensure!(
            output.status.success(),
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let metadata = serde_json::from_slice(&output.stdout).context("parsing cargo metadata")?;
        Ok(Self {
            root,
            boundary,
            metadata,
        })
    }

    fn members(&self) -> impl Iterator<Item = &Package> {
        self.metadata
            .packages
            .iter()
            .filter(|p| self.metadata.workspace_members.contains(&p.id))
    }

    fn member_names(&self) -> BTreeSet<String> {
        self.members().map(|p| p.name.clone()).collect()
    }

    fn member(&self, name: &str) -> Result<&Package> {
        self.members()
            .find(|p| p.name == name)
            .with_context(|| format!("{name} is not a workspace member"))
    }

    fn manifest(&self, package: &Package) -> Result<toml::Table> {
        read_toml(&package.manifest_path)
    }
}

fn read_toml(path: &Path) -> Result<toml::Table> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

/// Fails with every finding at once, so one run lists them all.
fn report(rule: &str, findings: Vec<String>) -> Result<()> {
    if findings.is_empty() {
        return Ok(());
    }
    bail!("{rule}:\n  {}", findings.join("\n  "))
}

#[test]
fn every_member_has_a_row_and_every_row_is_a_member() -> Result<()> {
    let ws = Workspace::load()?;
    let members = ws.member_names();
    let rows: BTreeSet<String> = ws.boundary.allowed.keys().cloned().collect();
    let mut findings = Vec::new();
    for missing in members.difference(&rows) {
        findings.push(format!("{missing} is a member with no row in [allowed]"));
    }
    for stale in rows.difference(&members) {
        findings.push(format!(
            "[allowed] has a row for {stale}, which is not a member"
        ));
    }
    let named = ws
        .boundary
        .runtime_free
        .crates
        .iter()
        .chain(ws.boundary.lint_overrides.keys())
        .chain(ws.boundary.extra_lints.keys());
    for name in named {
        if !members.contains(name) {
            findings.push(format!("boundary.toml names {name}, which is not a member"));
        }
    }
    report("boundary.toml and the workspace disagree", findings)
}

/// Rule 1: each member's workspace dependencies, of every kind, are a subset of its row.
#[test]
fn workspace_edges_are_allowed() -> Result<()> {
    let ws = Workspace::load()?;
    let members = ws.member_names();
    let mut findings = Vec::new();
    for package in ws.members() {
        let allowed = ws.boundary.allowed.get(&package.name);
        for dependency in &package.dependencies {
            if dependency.name == package.name || !members.contains(&dependency.name) {
                continue;
            }
            if !allowed.is_some_and(|row| row.contains(&dependency.name)) {
                findings.push(format!(
                    "{} depends on {} ({}), which its row does not allow",
                    package.name,
                    dependency.name,
                    dependency.kind.as_deref().unwrap_or("normal")
                ));
            }
        }
    }
    report("rule 1, allowed edges only", findings)
}

/// Rule 2: no runtime-free crate reaches an async runtime through normal dependencies.
#[test]
fn runtime_free_crates_reach_no_async_runtime() -> Result<()> {
    let ws = Workspace::load()?;
    let names: BTreeMap<&str, &str> = ws
        .metadata
        .packages
        .iter()
        .map(|p| (p.id.as_str(), p.name.as_str()))
        .collect();
    let nodes: BTreeMap<&str, &Node> = ws
        .metadata
        .resolve
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();
    let mut findings = Vec::new();
    for name in &ws.boundary.runtime_free.crates {
        let start = ws.member(name)?.id.as_str();
        // Breadth first, remembering how each package was reached, so a finding names the path.
        let mut via: BTreeMap<&str, &str> = BTreeMap::new();
        let mut queue = VecDeque::from([start]);
        while let Some(id) = queue.pop_front() {
            let node = nodes
                .get(id)
                .with_context(|| format!("{id} has no resolve node"))?;
            for dep in &node.deps {
                let normal = dep.dep_kinds.iter().any(|k| k.kind.is_none());
                if !normal || dep.pkg == start || via.contains_key(dep.pkg.as_str()) {
                    continue;
                }
                via.insert(&dep.pkg, id);
                queue.push_back(&dep.pkg);
            }
        }
        for &id in via.keys() {
            let reached = names.get(id).copied().unwrap_or(id);
            if ws.boundary.runtime_free.runtimes.contains(reached) {
                let mut path = vec![reached];
                let mut at = id;
                while let Some(&parent) = via.get(at) {
                    path.push(names.get(parent).copied().unwrap_or(parent));
                    at = parent;
                }
                path.reverse();
                findings.push(format!("{name} reaches {reached}: {}", path.join(" -> ")));
            }
        }
    }
    report(
        "rule 2, no runtime in the shared and kernel crates",
        findings,
    )
}

/// Rule 4: a provider crate has no edge, of any kind, to core, a family, transport, the
/// extension host or another provider. The SDK every out-of-tree kind names is held to the
/// same rule (K3), so a kind sees nothing of the application through it.
#[test]
fn providers_never_see_the_application() -> Result<()> {
    let ws = Workspace::load()?;
    let members = ws.member_names();
    let mut findings = Vec::new();
    for package in ws
        .members()
        .filter(|p| p.name.starts_with("sw-provider-") || p.name == "sw-sdk")
    {
        for dependency in &package.dependencies {
            let name = dependency.name.as_str();
            if name == package.name || !members.contains(name) {
                continue;
            }
            let forbidden = name == "sw-core"
                || name == "sw-transport"
                || name == "sw-extensions"
                || name.starts_with("sw-family-")
                || name.starts_with("sw-provider-");
            if forbidden {
                findings.push(format!("{} depends on {name}", package.name));
            }
        }
    }
    report("rule 4, providers never see the application", findings)
}

/// Rule 5: a family crate has no edge, of any kind, to another family, a provider or
/// transport. A family reaches an instance only through forge-compute's traits, and its
/// tests bring their own instance rather than a provider crate's.
#[test]
fn families_never_see_each_other() -> Result<()> {
    let ws = Workspace::load()?;
    let members = ws.member_names();
    let families: Vec<&Package> = ws
        .members()
        .filter(|p| p.name.starts_with("sw-family-"))
        .collect();
    ensure!(
        !families.is_empty(),
        "no forge-family-* crate is a member, so rule 5 checks nothing"
    );
    let mut findings = Vec::new();
    for package in families {
        for dependency in &package.dependencies {
            let name = dependency.name.as_str();
            if name == package.name || !members.contains(name) {
                continue;
            }
            let forbidden = name == "sw-transport"
                || name.starts_with("sw-family-")
                || name.starts_with("sw-provider-");
            if forbidden {
                findings.push(format!("{} depends on {name}", package.name));
            }
        }
    }
    report("rule 5, families never see each other", findings)
}

/// Rule 5b (cli.md, "Crates and the boundary"): a client crate holds no Forge logic and has
/// no edge to the kernel, core, a family, a provider, extensions, federation or transport.
#[test]
fn clients_hold_no_forge_logic() -> Result<()> {
    let ws = Workspace::load()?;
    let members = ws.member_names();
    let clients: Vec<&Package> = ws
        .members()
        .filter(|p| p.name.starts_with("sw-client-"))
        .collect();
    ensure!(
        !clients.is_empty(),
        "no client crate is a member, so the client boundary rule checks nothing"
    );
    let mut findings = Vec::new();
    for package in clients {
        for dependency in &package.dependencies {
            let name = dependency.name.as_str();
            if name == package.name || !members.contains(name) {
                continue;
            }
            let forbidden = matches!(
                name,
                "sw-kernel"
                    | "sw-kernel-types"
                    | "sw-core"
                    | "sw-compose"
                    | "sw-policy"
                    | "sw-extensions"
                    | "sw-federation"
                    | "sw-transport"
            ) || name.starts_with("sw-family-")
                || name.starts_with("sw-provider-");
            if forbidden {
                findings.push(format!("{} depends on {name}", package.name));
            }
        }
    }
    report("client boundary, clients hold no Forge logic", findings)
}

/// Rule 6: a provider or family is a normal dependency of a composition root only, or of a
/// crate boundary.toml names with its reason.
#[test]
fn only_composition_roots_register() -> Result<()> {
    let ws = Workspace::load()?;
    let members = ws.member_names();
    let composition = &ws.boundary.composition;
    let mut findings = Vec::new();
    for (name, reason) in &composition.exceptions {
        if !members.contains(name) {
            findings.push(format!("the exception names {name}, which is not a member"));
        }
        if reason.trim().is_empty() {
            findings.push(format!("the exception for {name} has no reason"));
        }
    }
    for package in ws.members() {
        if composition.roots.contains(&package.name)
            || composition.exceptions.contains_key(&package.name)
        {
            continue;
        }
        for dependency in &package.dependencies {
            let normal = dependency.kind.is_none();
            if normal && members.contains(&dependency.name) && registers(&dependency.name) {
                findings.push(format!(
                    "{} takes {} as a normal dependency, and only a composition root may",
                    package.name, dependency.name
                ));
            }
        }
    }
    report("rule 6, only composition roots register", findings)
}

/// The packages `start` reaches through normal dependencies, each with the path to it.
fn reached<'a>(ws: &'a Workspace, start: &'a str) -> Result<BTreeMap<&'a str, Vec<&'a str>>> {
    let names: BTreeMap<&str, &str> = ws
        .metadata
        .packages
        .iter()
        .map(|p| (p.id.as_str(), p.name.as_str()))
        .collect();
    let nodes: BTreeMap<&str, &Node> = ws
        .metadata
        .resolve
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();
    let mut via: BTreeMap<&str, &str> = BTreeMap::new();
    let mut queue = VecDeque::from([start]);
    while let Some(id) = queue.pop_front() {
        let node = nodes
            .get(id)
            .with_context(|| format!("{id} has no resolve node"))?;
        for dep in &node.deps {
            let normal = dep.dep_kinds.iter().any(|k| k.kind.is_none());
            if !normal || dep.pkg == start || via.contains_key(dep.pkg.as_str()) {
                continue;
            }
            via.insert(&dep.pkg, id);
            queue.push_back(&dep.pkg);
        }
    }
    let mut paths = BTreeMap::new();
    for &id in via.keys() {
        let mut path = vec![names.get(id).copied().unwrap_or(id)];
        let mut at = id;
        while let Some(&parent) = via.get(at) {
            path.push(names.get(parent).copied().unwrap_or(parent));
            at = parent;
        }
        path.reverse();
        paths.insert(names.get(id).copied().unwrap_or(id), path);
    }
    Ok(paths)
}

/// Rule 3: core reaches none of the crates boundary.toml names through normal dependencies,
/// and takes no provider or family as a normal dependency.
#[test]
fn core_stays_small_and_plain() -> Result<()> {
    let ws = Workspace::load()?;
    let core = &ws.boundary.core;
    let package = ws.member(&core.name)?;
    let mut findings = Vec::new();
    for (name, path) in reached(&ws, &package.id)? {
        if core.unreachable.contains(name) {
            findings.push(format!(
                "{} reaches {name}: {}",
                core.name,
                path.join(" -> ")
            ));
        }
    }
    for dependency in &package.dependencies {
        if dependency.kind.is_none() && registers(&dependency.name) {
            findings.push(format!(
                "{} takes {} as a normal dependency",
                core.name, dependency.name
            ));
        }
    }
    report("rule 3, core stays small and plain", findings)
}

/// The lines of `text` that count toward a size limit: not blank, not a comment, and not in
/// a test module, one under `#[cfg(test)]` or `#[cfg(all(test, ...))]`. Code after a test
/// module counts, so moving the tests to the top hides nothing. A `#[cfg(test)]` on any
/// other item, such as a lock only the tests take, counts too.
fn counted_lines(text: &str) -> usize {
    let lines: Vec<&str> = text.lines().collect();
    let mut count = 0;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim();
        let test_only = line == "#[cfg(test)]" || line.starts_with("#[cfg(all(test,");
        if test_only && let Some(end) = module_end(&lines, i + 1) {
            i = end + 1;
            continue;
        }
        if !line.is_empty() && !line.starts_with("//") {
            count += 1;
        }
        i += 1;
    }
    count
}

/// When the item that starts at `from`, past blank lines, comments and other attributes, is
/// a module: the index of its last line. That is its `mod name;` line, or the `}` at the
/// `mod` line's own indentation, as rustfmt writes it, that closes a module written in
/// place. `None` for any other item, or a module whose end is not found, which then counts.
fn module_end(lines: &[&str], from: usize) -> Option<usize> {
    let at = (from..lines.len()).find(|&k| {
        let l = lines[k].trim();
        !(l.is_empty() || l.starts_with("//") || l.starts_with("#["))
    })?;
    let line = lines[at];
    let trimmed = line.trim();
    let item = ["pub(crate) ", "pub(super) ", "pub "]
        .iter()
        .find_map(|p| trimmed.strip_prefix(p))
        .unwrap_or(trimmed);
    if !item.starts_with("mod ") {
        return None;
    }
    if item.ends_with(';') {
        return Some(at);
    }
    if !item.ends_with('{') {
        return None;
    }
    let indent = &line[..line.len() - line.trim_start().len()];
    (at + 1..lines.len()).find(|&k| {
        // The closing brace, alone or with a comment after it.
        lines[k]
            .strip_prefix(indent)
            .and_then(|rest| rest.strip_prefix('}'))
            .is_some_and(|rest| {
                let rest = rest.trim();
                rest.is_empty() || rest.starts_with("//")
            })
    })
}

/// Rule 10: core holds at most `max_lines` counted lines, and no file over
/// `max_file_lines` unless boundary.toml names it with its limit and reason.
#[test]
fn core_keeps_its_size_limit() -> Result<()> {
    let ws = Workspace::load()?;
    let core = &ws.boundary.core;
    let package = ws.member(&core.name)?;
    let src = package
        .manifest_path
        .parent()
        .context("core's manifest has no folder")?
        .join("src");
    let mut files = Vec::new();
    let mut folders = vec![src.clone()];
    while let Some(folder) = folders.pop() {
        for entry in
            std::fs::read_dir(&folder).with_context(|| format!("reading {}", folder.display()))?
        {
            let path = entry?.path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    let mut findings = Vec::new();
    let mut total = 0;
    for path in &files {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let lines = counted_lines(&text);
        total += lines;
        let relative = path
            .strip_prefix(&src)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        let limit = match core.exceptions.get(&relative) {
            Some(exception) if exception.reason.trim().is_empty() => {
                findings.push(format!("the exception for {relative} has no reason"));
                exception.limit
            }
            Some(exception) => exception.limit,
            None => core.max_file_lines,
        };
        if lines > limit {
            findings.push(format!(
                "{relative} has {lines} counted lines, over {limit}"
            ));
        }
    }
    if total > core.max_lines {
        findings.push(format!(
            "{} has {total} counted lines, over {}",
            core.name, core.max_lines
        ));
    }
    eprintln!(
        "{}: {total} counted lines in {} files",
        core.name,
        files.len()
    );
    report("rule 10, a size limit for core", findings)
}

#[test]
fn a_test_module_and_comments_do_not_count() {
    let text =
        "//! doc\nuse a;\n\n// note\nfn f() {}\n#[cfg(test)]\nmod tests {\n    fn g() {}\n}\n";
    assert_eq!(counted_lines(text), 2);
    // A test-only item that is not a module ends nothing; the module after it does.
    let text = "use a;\n#[cfg(test)]\nstatic LOCK: () = ();\nfn f() {}\n#[cfg(test)]\n#[allow(x)]\npub(crate) mod tests {\n    fn g() {}\n}\n";
    assert_eq!(counted_lines(text), 4);
    // A test module in its own file is not counted here, and what follows it is.
    assert_eq!(
        counted_lines("fn f() {}\n#[cfg(test)]\nmod tests;\nfn h() {}\n"),
        2
    );
    // A test module first hides none of the code after it.
    let text = "#[cfg(test)]\nmod tests {\n    fn g() {\n    }\n}\nfn f() {}\nfn h() {}\n";
    assert_eq!(counted_lines(text), 2);
    // A closing brace with a comment after it still ends the module, so the production code
    // after it counts and a later brace at the same indent does not swallow it.
    let text = "#[cfg(test)]\nmod tests {\n    fn g() {}\n} // end tests\nfn f() {\n}\nfn h() {}\n";
    assert_eq!(counted_lines(text), 3);
    // A module for the tests under a feature is a test module too.
    let text =
        "fn f() {}\n#[cfg(all(test, feature = \"harness\"))]\nmod gates {\n    fn g() {}\n}\n";
    assert_eq!(counted_lines(text), 1);
}

/// Rule 12: no Rust file under a member's `src/` holds more than `max_file_lines` counted
/// lines, unless boundary.toml lists it, with its limit and reason, or as generated. A listed
/// limit only falls: a listed file fails when it grows past its limit, when it falls more
/// than `slack` lines below it, and when it no longer exists.
#[test]
fn every_file_keeps_its_size_limit() -> Result<()> {
    let ws = Workspace::load()?;
    let rule = &ws.boundary.file_size;
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    for package in ws.members() {
        let src = package
            .manifest_path
            .parent()
            .context("a member's manifest has no folder")?
            .join("src");
        if !src.is_dir() {
            continue;
        }
        for path in rust_files(&src)? {
            let relative = path
                .strip_prefix(&ws.root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            seen.insert(relative.clone());
            if let Some(reason) = rule.generated.get(&relative) {
                if reason.trim().is_empty() {
                    findings.push(format!("the generated file {relative} has no reason"));
                }
                continue;
            }
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            let lines = counted_lines(&text);
            let Some(exception) = rule.exceptions.get(&relative) else {
                if lines > rule.max_file_lines {
                    findings.push(format!(
                        "{relative} has {lines} counted lines, over {}",
                        rule.max_file_lines
                    ));
                }
                continue;
            };
            let limit = exception.limit;
            if exception.reason.trim().is_empty() {
                findings.push(format!("the exception for {relative} has no reason"));
            }
            if limit <= rule.max_file_lines {
                findings.push(format!(
                    "{relative}'s limit of {limit} is not over {}: remove its exception",
                    rule.max_file_lines
                ));
            }
            if lines > limit {
                findings.push(format!(
                    "{relative} has {lines} counted lines, over its limit of {limit}"
                ));
            } else if lines + rule.slack < limit {
                findings.push(format!(
                    "{relative} has {lines} counted lines, more than {} below its limit of {limit}: lower the limit to {lines}",
                    rule.slack
                ));
            }
        }
    }
    for listed in rule.exceptions.keys().chain(rule.generated.keys()) {
        if !seen.contains(listed) {
            findings.push(format!(
                "boundary.toml lists {listed}, which is not a Rust file under a member's src/"
            ));
        }
    }
    eprintln!(
        "{} files, {} over {} lines and listed",
        seen.len(),
        rule.exceptions.len(),
        rule.max_file_lines
    );
    report("rule 12, a size limit for every file", findings)
}

/// Rust source with its comment lines dropped and every whitespace character removed, so an
/// attribute reads the same however rustfmt wraps it.
fn squeezed(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The lists inside each crate attribute of `text` that opens with `open`, squeezed.
fn inner_attribute_lists(text: &str, open: &str) -> Vec<String> {
    let text = squeezed(text);
    text.match_indices(open)
        .filter_map(|(at, _)| {
            let rest = text.get(at + open.len()..)?;
            let end = rest.find("))]")?;
            rest.get(..end).map(str::to_owned)
        })
        .collect()
}

/// The lints each `#![cfg_attr(not(test), deny(...))]` in `text` names.
fn denied_outside_tests(text: &str) -> Vec<BTreeSet<String>> {
    inner_attribute_lists(text, "#![cfg_attr(not(test),deny(")
        .iter()
        .map(|list| {
            list.split(',')
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .collect()
}

/// Whether `text` carries `#![cfg_attr(test, allow(clippy::disallowed_methods, reason = ...))]`.
fn allows_the_bans_in_tests(text: &str) -> bool {
    inner_attribute_lists(text, "#![cfg_attr(test,allow(")
        .iter()
        .any(|list| {
            list.split(',').any(|l| l == "clippy::disallowed_methods") && list.contains("reason=\"")
        })
}

#[test]
fn a_crate_attribute_reads_however_it_is_wrapped() {
    let text = "//! doc\n// #![cfg_attr(not(test), deny(clippy::todo))]\n#![cfg_attr(\n    not(test),\n    deny(\n        clippy::expect_used,\n        clippy::indexing_slicing,\n    )\n)]\n";
    assert_eq!(
        denied_outside_tests(text),
        [["clippy::expect_used", "clippy::indexing_slicing"]
            .map(str::to_owned)
            .into()]
    );
    assert!(allows_the_bans_in_tests(
        "#![cfg_attr(test, allow(clippy::disallowed_methods, reason = \"the bans hold non-test code\"))]"
    ));
    assert!(!allows_the_bans_in_tests(
        "#![cfg_attr(test, allow(clippy::disallowed_methods))]"
    ));
    assert!(!allows_the_bans_in_tests(
        "#![cfg_attr(test, allow(clippy::disallowed_types, reason = \"x\"))]"
    ));
}

/// Extra lints: a crate boundary.toml's `[extra_lints]` lists denies exactly those lints at
/// each crate root with `#![cfg_attr(not(test), deny(...))]`, and no other root carries such
/// an attribute.
#[test]
fn extra_lints_are_listed_and_denied_at_the_root() -> Result<()> {
    let ws = Workspace::load()?;
    let mut findings = Vec::new();
    for (name, extra) in &ws.boundary.extra_lints {
        if extra.reason.trim().is_empty() {
            findings.push(format!("[extra_lints.{name}] has no reason"));
        }
        if extra.lints.is_empty() {
            findings.push(format!("[extra_lints.{name}] lists no lint"));
        }
    }
    for package in ws.members() {
        let listed = ws.boundary.extra_lints.get(&package.name);
        for root in crate_roots(package) {
            let text = std::fs::read_to_string(root)
                .with_context(|| format!("reading {}", root.display()))?;
            let shown = root.strip_prefix(&ws.root).unwrap_or(root).display();
            let name = &package.name;
            match (listed, denied_outside_tests(&text).as_slice()) {
                (None, []) => {}
                (None, _) => findings.push(format!(
                    "{shown} denies lints outside tests, and [extra_lints] does not list {name}"
                )),
                (Some(_), []) => findings.push(format!(
                    "{shown} lacks the #![cfg_attr(not(test), deny(...))] that [extra_lints.{name}] lists"
                )),
                (Some(extra), [one]) if *one == extra.lints => {}
                (Some(extra), [one]) => findings.push(format!(
                    "{shown} denies {one:?} outside tests, and [extra_lints.{name}] lists {:?}",
                    extra.lints
                )),
                (Some(_), _) => findings.push(format!(
                    "{shown} has more than one #![cfg_attr(not(test), deny(...))]"
                )),
            }
        }
    }
    report("extra lints", findings)
}

/// Clippy reads the first `clippy.toml` it finds from a crate's folder upward, and a file
/// below the root replaces the root's rather than merging with it. So no folder from a
/// member up to the root, the root excepted, holds one.
#[test]
fn only_the_root_configures_clippy() -> Result<()> {
    let ws = Workspace::load()?;
    let mut findings = BTreeSet::new();
    for package in ws.members() {
        let mut dir = package.manifest_path.parent();
        while let Some(at) = dir {
            if at == ws.root || !at.starts_with(&ws.root) {
                break;
            }
            for name in ["clippy.toml", ".clippy.toml"] {
                let path = at.join(name);
                if path.exists() {
                    findings.insert(format!(
                        "{} replaces the root's clippy.toml for {}",
                        path.strip_prefix(&ws.root).unwrap_or(&path).display(),
                        package.name
                    ));
                }
            }
            dir = at.parent();
        }
    }
    report(
        "one clippy configuration, at the root",
        findings.into_iter().collect(),
    )
}

/// Every lib and bin crate root carries
/// `#![cfg_attr(test, allow(clippy::disallowed_methods, reason = "..."))]`: clippy holds
/// non-test code to the bans in the root clippy.toml, and an ast-grep rule holds test code
/// (development-loop-plan.md, "Phase 2"). Skipped, with a note, while no root carries the
/// line, and enforced from the commit that adds the first.
#[test]
fn every_crate_root_allows_the_bans_in_tests() -> Result<()> {
    let ws = Workspace::load()?;
    let mut carrying = 0;
    let mut findings = Vec::new();
    for package in ws.members() {
        for root in crate_roots(package) {
            let text = std::fs::read_to_string(root)
                .with_context(|| format!("reading {}", root.display()))?;
            if allows_the_bans_in_tests(&text) {
                carrying += 1;
            } else {
                findings.push(format!(
                    "{} lacks #![cfg_attr(test, allow(clippy::disallowed_methods, reason = \"...\"))]",
                    root.strip_prefix(&ws.root).unwrap_or(root).display()
                ));
            }
        }
    }
    if carrying == 0 {
        eprintln!(
            "note: no crate root allows clippy::disallowed_methods in its tests yet, so this rule is skipped until one does"
        );
        return Ok(());
    }
    report(
        "the bans are allowed in tests at every crate root",
        findings,
    )
}

/// The packages, each with its enabled features, in a composition root's normal graph with
/// its default features, as `cargo tree` resolves it for that package alone.
fn root_graph(ws: &Workspace, root: &str, features: &[&str]) -> Result<Vec<(String, Vec<String>)>> {
    Ok(graph(ws, root, features, "normal")?
        .into_iter()
        .map(|(package, features)| (package.name, features))
        .collect())
}

/// A package of a resolved graph: its name and its version, since one graph may hold two
/// versions of a name and each is its own build.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Resolved {
    name: String,
    version: String,
}

impl std::fmt::Display for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.name, self.version)
    }
}

/// The packages, each with its enabled features in name order, that `root`'s `edges` reach
/// with `features`, as `cargo tree` resolves them for that package alone. A package built
/// both for the host and for the target is listed once for each feature set it has.
fn graph(
    ws: &Workspace,
    root: &str,
    features: &[&str],
    edges: &str,
) -> Result<Vec<(Resolved, Vec<String>)>> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .args([
            "tree", "--color", "never", "-p", root, "-e", edges, "--prefix", "none", "--format",
            "{p}|{f}", "--locked",
        ])
        .arg("--manifest-path")
        .arg(ws.root.join("Cargo.toml"));
    if !features.is_empty() {
        command.args(["--features", &features.join(",")]);
    }
    let output = command.output().context("running cargo tree")?;
    ensure!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let (package, features) = line.split_once('|')?;
            let mut words = package.split_whitespace();
            let package = Resolved {
                name: words.next()?.to_owned(),
                version: words.next()?.to_owned(),
            };
            let mut features: Vec<String> = features
                .trim_end_matches(" (*)")
                .split(',')
                .filter(|f| !f.is_empty())
                .map(str::to_owned)
                .collect();
            features.sort();
            Some((package, features))
        })
        .collect())
}

/// The feature sets each package of a graph has: one for a package built once, more for
/// one built for the host and for the target with different features.
fn feature_sets(graph: Vec<(Resolved, Vec<String>)>) -> BTreeMap<Resolved, BTreeSet<Vec<String>>> {
    let mut sets: BTreeMap<Resolved, BTreeSet<Vec<String>>> = BTreeMap::new();
    for (package, features) in graph {
        sets.entry(package).or_default().insert(features);
    }
    sets
}

/// `sets` as `[a,b] and [a]`, for a finding.
fn listed(sets: &BTreeSet<Vec<String>>) -> String {
    sets.iter()
        .map(|features| format!("[{}]", features.join(",")))
        .collect::<Vec<_>>()
        .join(" and ")
}

/// Rule 7: nothing in forged's normal graph with its default features enables the `faults`
/// feature of forge-kernel, forge-provider-fake or forge-store; its `harness` feature may.
/// The power-loss VFS, which is test-only, is in neither graph, and neither graph enables
/// forge-extensions' `planted` bugs (K2 phase 1), nor those of forge-family-access and
/// forge-broker (D2), nor forge-family-pools' (D3).
#[test]
fn fault_injection_never_ships() -> Result<()> {
    let ws = Workspace::load()?;
    let mut findings = Vec::new();
    for root in &ws.boundary.composition.roots {
        if !ws.member_names().contains(root) {
            continue;
        }
        for (package, features) in root_graph(&ws, root, &[])? {
            if matches!(
                package.as_str(),
                "sw-kernel" | "sw-kernel-types" | "sw-provider-fake" | "sw-store"
            ) && features.iter().any(|f| f == "faults")
            {
                findings.push(format!("{root}'s default graph enables {package}'s faults"));
            }
            if package == "sw-power-loss" {
                findings.push(format!("{root}'s default graph links the power-loss VFS"));
            }
            if package == "tokio" && features.iter().any(|f| f == "test-util") {
                findings.push(format!(
                    "{root}'s default graph enables tokio's test-util, the paused clock of tests"
                ));
            }
            if matches!(
                package.as_str(),
                "sw-extensions" | "sw-family-access" | "sw-family-pools" | "sw-broker"
            ) && features.iter().any(|f| f == "planted")
            {
                findings.push(format!(
                    "{root}'s default graph enables {package}'s planted bugs"
                ));
            }
        }
    }
    let harness = root_graph(&ws, "swd", &["harness"])?;
    for (package, features) in &harness {
        if package == "sw-power-loss"
            || (package == "sw-store" && features.iter().any(|f| f == "faults"))
        {
            findings.push(format!(
                "forged's harness graph reaches {package}'s power-loss test code"
            ));
        }
        if matches!(
            package.as_str(),
            "sw-extensions" | "sw-family-access" | "sw-family-pools" | "sw-broker"
        ) && features.iter().any(|f| f == "planted")
        {
            findings.push(format!(
                "forged's harness graph enables {package}'s planted bugs"
            ));
        }
    }
    ensure!(
        harness
            .iter()
            .any(|(p, f)| p == "sw-provider-fake" && f.iter().any(|f| f == "faults")),
        "forged's harness feature should reach the fake kind's faults, or this check proves nothing"
    );
    report("rule 7, fault injection never ships", findings)
}

/// swd's harness tests reuse the harness binary's build. `cargo test -p swd --features
/// harness` resolves the features of swd's development dependencies with its own, and
/// `cargo build -p swd --features harness --bin swd-harness` resolves them without. A feature
/// only the development dependencies enable on a package both graphs hold gives that package
/// two builds, and every crate above it two as well: `tokio/test-util` did, and each land
/// compiled every crate over tokio twice in debug. The `harness` feature now enables it, and
/// this holds the two graphs to the same features, in two passes.
///
/// The target pass reads the graphs without build dependencies and procedural macros, where
/// each package is built once: a package of the binary's graph has exactly the features it
/// has in the tests' graph. The whole pass adds the build dependencies, where a package may
/// be built for the host and for the target: each feature set a package has in the binary's
/// graph is one it has in the tests'. `cargo tree` does not say which build a line is, so the
/// whole pass cannot see a host build's split that a target build of the same package and
/// version happens to cover; the target pass has no such gap.
#[test]
fn the_harness_tests_build_the_harness_binarys_packages_once() -> Result<()> {
    let ws = Workspace::load()?;
    let sets =
        |edges: &str| -> Result<_> { Ok(feature_sets(graph(&ws, "swd", &["harness"], edges)?)) };
    let mut findings = Vec::new();
    let mut split = BTreeSet::new();
    let fix = "add the tests' features to swd's harness feature, or both builds compile it and every crate over it";

    let binary = sets("normal,no-proc-macro")?;
    let tests = sets("normal,dev,no-proc-macro")?;
    ensure!(
        tests.keys().any(|p| p.name == "sw-harness"),
        "the tests' graph should hold swd's development dependencies, or this check proves nothing"
    );
    for (package, of_binary) in &binary {
        let of_tests = tests.get(package).cloned().unwrap_or_default();
        ensure!(
            of_binary.len() == 1 && of_tests.len() == 1,
            "{package} has the features {} in the harness binary's target graph and {} in the tests': the target pass reads one build of each package, so it must be read another way",
            listed(of_binary),
            listed(&of_tests)
        );
        if *of_binary != of_tests {
            split.insert(package.clone());
            findings.push(format!(
                "{package} has the features {} in the harness binary's graph and {} in the harness tests': {fix}",
                listed(of_binary),
                listed(&of_tests)
            ));
        }
    }

    let tests = sets("normal,build,dev")?;
    for (package, of_binary) in sets("normal,build")? {
        let of_tests = tests.get(&package).cloned().unwrap_or_default();
        if !of_binary.is_subset(&of_tests) && !split.contains(&package) {
            findings.push(format!(
                "{package} has the features {} in the harness binary's graph with its build dependencies and {} in the harness tests': {fix}",
                listed(&of_binary),
                listed(&of_tests)
            ));
        }
    }
    report(
        "the harness tests reuse the harness binary's build",
        findings,
    )
}

/// Rule 11's words: the 25 items whose meaning is a managed product, as provider-kinds.md lists
/// and counts them ("managed product terms in the shared contract"), with `GuestDir`, whose
/// `GuestDir::Repository` the design counts by hand. The stages, the lifecycle kinds, the
/// lifecycle request's members, a deletion's `credentials_removed`, the stack's repository
/// path and the busy probe.
const MANAGED_PRODUCT_TERMS: &[&str] = &[
    "Database",
    "Credentials",
    "Companion",
    "Repositories",
    "Build",
    "Stack",
    "Services",
    "Base",
    "Provision",
    "Refresh",
    "branch",
    "seed",
    "resource_profile",
    "offline",
    "no_credentials",
    "no_agent_credentials",
    "refresh_db",
    "resume",
    "repair",
    "credentials_removed",
    "RepositoryPath",
    "BUSY_PROBE",
    "busy_probe",
    "Activity",
    "GuestDir",
    "company",
];

/// The whole words of `text` that are managed product terms, as `rg -w` finds them: a term between
/// characters that are not letters, digits or underscores.
fn managed_product_terms(text: &str) -> BTreeSet<&str> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| MANAGED_PRODUCT_TERMS.contains(word))
        .collect()
}

/// Every Rust file under `dir`.
fn rust_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            files.extend(rust_files(&path)?);
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Rule 11: `forge-compute`, the contract every provider kind is held to, names nothing of
/// a managed product (provider-kinds.md, K1 phase 5). Managed guest stages, its lifecycle request,
/// its guest paths and its busy probe are the machines family's, so a kind passes the
/// conformance suite with no managed product knowledge. Comments and tests count too, as the design's
/// command counts them, so a word returns only by a reviewed change to this list.
#[test]
fn the_shared_contract_names_nothing_of_managed_products() -> Result<()> {
    let ws = Workspace::load()?;
    let src = ws.root.join("core/compute/src");
    let mut findings = Vec::new();
    let files = rust_files(&src)?;
    ensure!(
        !files.is_empty(),
        "{} holds no Rust, or this check proves nothing",
        src.display()
    );
    for path in files {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        for (n, line) in text.lines().enumerate() {
            for term in managed_product_terms(line) {
                findings.push(format!(
                    "{}:{} names {term}",
                    path.strip_prefix(&ws.root).unwrap_or(&path).display(),
                    n + 1
                ));
            }
        }
    }
    report(
        "rule 11, the shared contract names nothing of a managed product",
        findings,
    )
}

/// The check finds a term as a whole word wherever it stands, and a word that only holds
/// one is not a term.
#[test]
fn a_managed_product_term_is_found_as_a_whole_word() {
    assert_eq!(
        managed_product_terms("Stage::Build, request.branch; // a seed"),
        ["Build", "branch", "seed"].into()
    );
    assert!(
        managed_product_terms("pub type Builder = Seeded; branches baseline Stacked").is_empty()
    );
}

/// Rule 8: no library crate lists anyhow as a normal dependency.
#[test]
fn anyhow_stays_out_of_libraries() -> Result<()> {
    let ws = Workspace::load()?;
    let library = ["lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"];
    let mut findings = Vec::new();
    for package in ws.members() {
        let is_library = package
            .targets
            .iter()
            .any(|t| t.kind.iter().any(|k| library.contains(&k.as_str())));
        let uses_anyhow = package
            .dependencies
            .iter()
            .any(|d| d.name == "anyhow" && d.kind.is_none());
        if is_library && uses_anyhow {
            findings.push(format!(
                "{} is a library with anyhow as a normal dependency",
                package.name
            ));
        }
    }
    report("rule 8, anyhow stays out of libraries", findings)
}

/// Rule 9, members: every external dependency is `workspace = true`; a workspace crate is a
/// path dependency.
#[test]
fn every_external_dependency_comes_from_the_workspace() -> Result<()> {
    let ws = Workspace::load()?;
    let members = ws.member_names();
    let mut findings = Vec::new();
    for package in ws.members() {
        let manifest = ws.manifest(package)?;
        let mut tables: Vec<(String, &toml::Table)> = Vec::new();
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(table) = manifest.get(section).and_then(toml::Value::as_table) {
                tables.push((section.to_string(), table));
            }
        }
        if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
            for (platform, target) in targets {
                for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    if let Some(table) = target.get(section).and_then(toml::Value::as_table) {
                        tables.push((format!("target.{platform}.{section}"), table));
                    }
                }
            }
        }
        for (section, table) in tables {
            for (name, spec) in table {
                let inherited = spec
                    .get("workspace")
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                let local = spec.get("path").is_some() && members.contains(name);
                if !inherited && !local {
                    findings.push(format!(
                        "{} [{section}] {name} is not `workspace = true`",
                        package.name
                    ));
                }
            }
        }
    }
    report("rule 9, one version list", findings)
}

/// Rule 9, the root: every `[workspace.dependencies]` line is an exact pin with its reason
/// in a comment on the same line.
#[test]
fn every_workspace_dependency_is_pinned_with_a_reason() -> Result<()> {
    let ws = Workspace::load()?;
    let path = ws.root.join("Cargo.toml");
    let text = std::fs::read_to_string(&path).context("reading the root manifest")?;
    let manifest: toml::Table = toml::from_str(&text).context("parsing the root manifest")?;
    let dependencies = manifest
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
        .context("the root manifest has no [workspace.dependencies]")?;
    let mut findings = Vec::new();
    for (name, spec) in dependencies {
        let version = match spec {
            toml::Value::String(version) => Some(version.as_str()),
            other => other.get("version").and_then(toml::Value::as_str),
        };
        if !version.is_some_and(|v| v.starts_with('=')) {
            findings.push(format!("{name} is not pinned with an exact `=` version"));
        }
    }
    let mut in_section = false;
    let mut listed = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_section = line == "[workspace.dependencies]";
            continue;
        }
        if !in_section || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, _)) = line.split_once('=') else {
            findings.push(format!(
                "unexpected line in [workspace.dependencies]: {line}"
            ));
            continue;
        };
        let name = name.trim().to_string();
        let reason = line.rsplit_once(" # ").map(|(_, reason)| reason.trim());
        if reason.is_none_or(str::is_empty) {
            findings.push(format!("{name} has no reason in a comment on its line"));
        }
        listed.insert(name);
    }
    for name in dependencies.keys() {
        if !listed.contains(name) {
            findings.push(format!(
                "{name} must be written on one line with its reason"
            ));
        }
    }
    report("rule 9, one version list", findings)
}

/// Lints: every member inherits the workspace's lints, or carries the workspace's table with
/// only the overrides boundary.toml records.
#[test]
fn every_member_takes_the_workspace_lints() -> Result<()> {
    let ws = Workspace::load()?;
    let root = read_toml(&ws.root.join("Cargo.toml"))?;
    let workspace_lints = root
        .get("workspace")
        .and_then(|w| w.get("lints"))
        .and_then(toml::Value::as_table)
        .context("the root manifest has no [workspace.lints]")?;
    let mut findings = Vec::new();
    for package in ws.members() {
        let manifest = ws.manifest(package)?;
        let lints = manifest.get("lints").and_then(toml::Value::as_table);
        let inherits = lints
            .and_then(|l| l.get("workspace"))
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        match (ws.boundary.lint_overrides.get(&package.name), lints) {
            (None, _) if inherits => {}
            (None, _) => findings.push(format!("{} must set lints.workspace = true", package.name)),
            (Some(o), _) if o.reason.trim().is_empty() => {
                findings.push(format!("{}'s lint override has no reason", package.name));
            }
            (Some(_), None) => findings.push(format!("{} has no [lints] table", package.name)),
            (Some(o), Some(own)) => {
                let mut expected = workspace_lints.clone();
                for (key, level) in &o.lints {
                    let Some((tool, lint)) = key.split_once('.') else {
                        findings.push(format!("override {key} must be <tool>.<lint>"));
                        continue;
                    };
                    let table = expected
                        .entry(tool)
                        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
                    if let Some(table) = table.as_table_mut() {
                        table.insert(lint.to_string(), toml::Value::String(level.clone()));
                    }
                }
                if *own != expected {
                    findings.push(format!(
                        "{}'s [lints] must equal the workspace's but for {:?}",
                        package.name,
                        o.lints.keys().collect::<Vec<_>>()
                    ));
                }
            }
        }
    }
    report("workspace lints", findings)
}

/// Rule 13: every crate whose public API is listed is a member with a library, and has its
/// listing; tests/api.rs compares each listing with the sources.
#[test]
fn every_listed_surface_crate_has_its_listing() -> Result<()> {
    let ws = Workspace::load()?;
    let mut findings = Vec::new();
    for name in &ws.boundary.api_listing.crates {
        let Ok(package) = ws.member(name) else {
            findings.push(format!(
                "{name} is listed under [api_listing] but is not a member"
            ));
            continue;
        };
        if !package
            .targets
            .iter()
            .any(|t| t.kind.iter().any(|k| k == "lib"))
        {
            findings.push(format!(
                "{name} has no library, so it has no public API to list"
            ));
        }
        let listing = ws
            .root
            .join("testing/boundary/api")
            .join(format!("{name}.txt"));
        if !listing.is_file() {
            findings.push(format!(
                "{name} has no {}: run SOMEWHERE_API_BLESS=1 cargo test -p sw-boundary --test api",
                listing.display()
            ));
        }
    }
    report("rule 13, the public API listings", findings)
}

const PLANNER_FORBIDDEN_KINDS: &[&str] = &[
    "routed",
    "ssh-forward",
    "ssh_forward",
    "tailscale",
    "iroh",
    "wireguard",
    "firecracker",
    "apple",
    "docker",
    "boat",
    "gitlab",
    "github",
    "youtrack",
    "proget",
    "org-pack",
];

fn find_forbidden_kind_names(text: &str) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        for &term in PLANNER_FORBIDDEN_KINDS {
            let mut rest = lower.as_str();
            while let Some(pos) = rest.find(term) {
                let before = rest[..pos].chars().next_back();
                let after = rest[pos + term.len()..].chars().next();
                let word_char = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
                if !before.is_some_and(word_char) && !after.is_some_and(word_char) {
                    hits.push((idx + 1, term));
                    break;
                }
                rest = &rest[pos + term.len()..];
            }
        }
    }
    hits
}

/// Rule 14 (facts-and-offers.md, F1): the condition planner (`forge-conditions`) and work
/// front-door (`forge-family-work`) must never name any compute, network, code-host, ticket or
/// registry kind.
#[test]
fn planner_and_work_family_name_no_provider_or_network_kind() -> Result<()> {
    let ws = Workspace::load()?;
    let mut findings = Vec::new();
    for crate_name in ["sw-conditions", "sw-family-work"] {
        let Ok(package) = ws.member(crate_name) else {
            continue;
        };
        let Some(src) = package.manifest_path.parent().map(|p| p.join("src")) else {
            continue;
        };
        let mut stack = vec![src.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir)? {
                let path = entry?.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&path)?;
                    for (line, term) in find_forbidden_kind_names(&text) {
                        findings.push(format!(
                            "{}:{line}: forbidden kind name {term:?} in {crate_name}",
                            path.display()
                        ));
                    }
                }
            }
        }
    }
    report("rule 14, no kind names in planner or work family", findings)
}

#[test]
fn a_planted_kind_name_fails_the_planner_boundary_rule() {
    let planted = r#"
fn choose(kind: &str) -> bool {
    kind == "tailscale" || kind == "ssh-forward"
}
"#;
    let hits = find_forbidden_kind_names(planted);
    assert!(
        hits.iter().any(|(_, t)| *t == "tailscale")
            && hits.iter().any(|(_, t)| *t == "ssh-forward"),
        "planted kind names must be caught: {hits:?}"
    );
}

#[derive(Debug, Clone)]
struct AstGrepRule {
    file: String,
    id: String,
    files: Vec<String>,
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some((inner, _)) = rest.split_once('"')
    {
        return inner.to_owned();
    }
    if let Some(rest) = trimmed.strip_prefix('\'')
        && let Some((inner, _)) = rest.split_once('\'')
    {
        return inner.to_owned();
    }
    trimmed
        .split_once(" #")
        .map_or(trimmed, |(before, _)| before)
        .trim()
        .to_owned()
}

fn parse_ast_grep_docs(text: &str) -> Vec<(Option<String>, Vec<String>)> {
    let mut docs = Vec::new();
    let mut current_id: Option<String> = None;
    let mut current_files: Vec<String> = Vec::new();
    let mut in_files = false;

    let flush = |docs: &mut Vec<(Option<String>, Vec<String>)>,
                 id: &mut Option<String>,
                 files: &mut Vec<String>| {
        if id.is_some() || !files.is_empty() {
            docs.push((id.take(), std::mem::take(files)));
        }
    };

    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed == "---" {
            flush(&mut docs, &mut current_id, &mut current_files);
            in_files = false;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_top_level = raw.chars().next().is_some_and(|c| !c.is_whitespace());
        if is_top_level {
            in_files = false;
            if let Some(rest) = trimmed.strip_prefix("id:") {
                let id = unquote_yaml_scalar(rest);
                if !id.is_empty() {
                    current_id = Some(id);
                }
            } else if let Some(rest) = trimmed.strip_prefix("files:") {
                let rest = rest.trim();
                if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    for item in inner.split(',') {
                        let glob = unquote_yaml_scalar(item);
                        if !glob.is_empty() {
                            current_files.push(glob);
                        }
                    }
                } else if rest.is_empty() {
                    in_files = true;
                }
            }
        } else if in_files && let Some(item) = trimmed.strip_prefix('-') {
            let glob = unquote_yaml_scalar(item);
            if !glob.is_empty() {
                current_files.push(glob);
            }
        }
    }
    flush(&mut docs, &mut current_id, &mut current_files);
    docs
}

fn segment_match(pat: &str, text: &str) -> bool {
    let pat_chars: Vec<char> = pat.chars().collect();
    let text_chars: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < text_chars.len() {
        match (pat_chars.get(pi).copied(), text_chars.get(ti).copied()) {
            (Some('*'), _) => {
                star_pi = Some(pi);
                star_ti = ti;
                pi += 1;
            }
            (Some('?'), Some(_)) => {
                pi += 1;
                ti += 1;
            }
            (Some(pc), Some(tc)) if pc == tc => {
                pi += 1;
                ti += 1;
            }
            _ => {
                if let Some(sp) = star_pi {
                    pi = sp + 1;
                    star_ti += 1;
                    ti = star_ti;
                } else {
                    return false;
                }
            }
        }
    }
    pat_chars.iter().skip(pi).all(|&c| c == '*')
}

fn glob_match(pattern: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let path_segs: Vec<&str> = path.split('/').collect();
    let mut dp = vec![false; path_segs.len() + 1];
    if let Some(first) = dp.first_mut() {
        *first = true;
    }
    for pat_seg in pat_segs {
        let mut next = vec![false; path_segs.len() + 1];
        if pat_seg == "**" {
            let mut seen = false;
            for (j, slot) in next.iter_mut().enumerate() {
                if dp.get(j).copied().unwrap_or(false) {
                    seen = true;
                }
                *slot = seen;
            }
        } else {
            for (j, path_seg) in path_segs.iter().enumerate() {
                if dp.get(j).copied().unwrap_or(false)
                    && segment_match(pat_seg, path_seg)
                    && let Some(slot) = next.get_mut(j + 1)
                {
                    *slot = true;
                }
            }
        }
        dp = next;
    }
    dp.last().copied().unwrap_or(false)
}

#[derive(Debug, Clone)]
struct AstGrepFixture {
    file: String,
    id: String,
    invalid_count: usize,
}

fn parse_ast_grep_fixtures(file: &str, text: &str) -> Vec<AstGrepFixture> {
    let mut fixtures = Vec::new();
    let mut current_id: Option<String> = None;
    let mut invalid_count = 0usize;
    let mut in_invalid = false;

    let flush = |fixtures: &mut Vec<AstGrepFixture>, id: &mut Option<String>, count: &mut usize| {
        if let Some(id) = id.take() {
            fixtures.push(AstGrepFixture {
                file: file.to_owned(),
                id,
                invalid_count: *count,
            });
        }
        *count = 0;
    };

    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed == "---" {
            flush(&mut fixtures, &mut current_id, &mut invalid_count);
            in_invalid = false;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_top_level = raw.chars().next().is_some_and(|c| !c.is_whitespace());
        if is_top_level {
            in_invalid = false;
            if let Some(rest) = trimmed.strip_prefix("id:") {
                let id = unquote_yaml_scalar(rest);
                if !id.is_empty() {
                    current_id = Some(id);
                }
            } else if let Some(rest) = trimmed.strip_prefix("invalid:") {
                let rest = rest.trim();
                if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    invalid_count += inner
                        .split(',')
                        .map(unquote_yaml_scalar)
                        .filter(|s| !s.is_empty())
                        .count();
                } else if rest.is_empty() {
                    in_invalid = true;
                } else {
                    invalid_count += 1;
                }
            }
        } else if in_invalid && trimmed.starts_with('-') {
            invalid_count += 1;
        }
    }
    flush(&mut fixtures, &mut current_id, &mut invalid_count);
    fixtures
}

fn check_ast_grep_rules(
    rules: &[AstGrepRule],
    fixtures: &[AstGrepFixture],
    repo_files: &[String],
) -> Vec<String> {
    let mut findings = Vec::new();
    let mut tested_ids = BTreeSet::new();
    for fixture in fixtures {
        tested_ids.insert(fixture.id.as_str());
        if fixture.invalid_count == 0 {
            findings.push(format!(
                "{}: fixture {} has no invalid: entries",
                fixture.file, fixture.id
            ));
        }
    }
    for rule in rules {
        if !tested_ids.contains(rule.id.as_str()) {
            findings.push(format!(
                "{}: rule {} has no planted fixture in lint/ast-grep-tests/",
                rule.file, rule.id
            ));
        }
        for glob in &rule.files {
            if !repo_files.iter().any(|f| glob_match(glob, f)) {
                findings.push(format!(
                    "{} [{}]: files glob {glob:?} matches 0 files",
                    rule.file, rule.id
                ));
            }
        }
    }
    findings
}

fn yml_files_in(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path.is_file() && path.extension().is_some_and(|e| e == "yml" || e == "yaml") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn repo_files_from_git(root: &Path) -> Result<Vec<String>> {
    let output = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--deduplicate",
        ])
        .current_dir(root)
        .output()
        .context("running git ls-files")?;
    ensure!(
        output.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut files = Vec::new();
    for raw in output.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rel = String::from_utf8(raw.to_vec()).context("non-UTF-8 path in git ls-files")?;
        if root.join(&rel).is_file() {
            files.push(rel);
        }
    }
    Ok(files)
}

#[test]
fn every_ast_grep_rule_has_a_fixture_and_nonempty_files_glob() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let root = root.canonicalize().context("the repository root")?;
    let rules_dir = root.join("lint/ast-grep");
    let tests_dir = root.join("lint/ast-grep-tests");

    let mut rules = Vec::new();
    for path in yml_files_in(&rules_dir)? {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        for (id, files) in parse_ast_grep_docs(&text) {
            if let Some(id) = id {
                rules.push(AstGrepRule {
                    file: rel.clone(),
                    id,
                    files,
                });
            }
        }
    }
    ensure!(
        !rules.is_empty(),
        "no ast-grep rules found in {}, so the meta-guard checks nothing",
        rules_dir.display()
    );

    let mut fixtures = Vec::new();
    for path in yml_files_in(&tests_dir)? {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        fixtures.extend(parse_ast_grep_fixtures(&rel, &text));
    }

    let repo_files = repo_files_from_git(&root)?;
    let findings = check_ast_grep_rules(&rules, &fixtures, &repo_files);
    report(
        "ast-grep rules must have planted fixtures and non-empty files globs",
        findings,
    )
}

#[test]
fn planted_ast_grep_meta_guard_violations_fail() {
    let rule_without_fixture_yml = r#"
id: synthetic-missing-fixture
language: rust
files:
  - "core/**/*.rs"
"#;
    let rule_with_dead_glob_yml = r#"
id: synthetic-dead-glob
language: go
files:
  - "deleted/**/*.go"
---
id: synthetic-missing-invalid
language: rust
files:
  - "**/*.rs"
---
id: synthetic-empty-invalid
language: rust
files:
  - "**/*.rs"
---
id: synthetic-valid
language: rust
files:
  - "**/*.rs"
"#;
    let mut rules = Vec::new();
    for (file, text) in [
        ("lint/ast-grep/a.yml", rule_without_fixture_yml),
        ("lint/ast-grep/b.yml", rule_with_dead_glob_yml),
    ] {
        for (id, files) in parse_ast_grep_docs(text) {
            if let Some(id) = id {
                rules.push(AstGrepRule {
                    file: file.to_owned(),
                    id,
                    files,
                });
            }
        }
    }
    let fixtures_yml = r#"
id: synthetic-dead-glob
invalid:
  - "bad()"
---
id: synthetic-missing-invalid
valid:
  - "ok()"
---
id: synthetic-empty-invalid
valid:
  - "ok()"
invalid: []
---
id: synthetic-valid
valid:
  - "ok()"
invalid:
  - "bad()"
"#;
    let fixtures = parse_ast_grep_fixtures("lint/ast-grep-tests/t.yml", fixtures_yml);
    let repo_files = vec!["core/kernel/src/lib.rs".to_owned()];

    let findings = check_ast_grep_rules(&rules, &fixtures, &repo_files);
    assert_eq!(findings.len(), 4, "unexpected findings: {findings:?}");
    assert!(
        findings
            .iter()
            .any(|f| f.contains("synthetic-missing-fixture") && f.contains("no planted fixture")),
        "missing-fixture rule must fail loudly: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("synthetic-dead-glob") && f.contains("deleted/**/*.go")),
        "dead-glob rule must fail loudly: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("synthetic-missing-invalid") && f.contains("no invalid: entries")),
        "fixture missing invalid: must fail loudly: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("synthetic-empty-invalid") && f.contains("no invalid: entries")),
        "fixture with empty invalid: [] must fail loudly: {findings:?}"
    );
}

fn is_command_ctor(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Call(call) => {
            if let syn::Expr::Path(p) = &*call.func {
                let segs: Vec<String> = p
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                if segs.len() >= 2
                    && segs[segs.len() - 2] == "Command"
                    && segs[segs.len() - 1] == "new"
                {
                    return true;
                }
            }
            false
        }
        syn::Expr::MethodCall(mc) => is_command_ctor(&mc.receiver),
        syn::Expr::Reference(r) => is_command_ctor(&r.expr),
        syn::Expr::Paren(p) => is_command_ctor(&p.expr),
        _ => false,
    }
}

fn is_forks_guard_call(call: &syn::ExprCall) -> bool {
    let syn::Expr::Path(p) = &*call.func else {
        return false;
    };
    let segs: Vec<String> = p
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    if segs.len() < 2 {
        return false;
    }
    let last = segs[segs.len() - 1].as_str();
    let prev = segs[segs.len() - 2].as_str();
    matches!(prev, "sw_forks" | "crate") && matches!(last, "spawn_tokio" | "output_std")
}

fn root_ident_of(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Path(p) if p.path.segments.len() == 1 => {
            Some(p.path.segments[0].ident.to_string())
        }
        syn::Expr::MethodCall(mc) => root_ident_of(&mc.receiver),
        syn::Expr::Reference(r) => root_ident_of(&r.expr),
        syn::Expr::Paren(p) => root_ident_of(&p.expr),
        _ => None,
    }
}

fn returns_command(output: &syn::ReturnType) -> bool {
    let syn::ReturnType::Type(_, ty) = output else {
        return false;
    };
    let syn::Type::Path(tp) = &**ty else {
        return false;
    };
    tp.path
        .segments
        .last()
        .is_some_and(|s| s.ident == "Command")
}

#[derive(Default)]
struct FnForksAudit {
    cmd_vars: BTreeSet<String>,
    cmd_news: usize,
    guard_calls: usize,
    direct_methods: Vec<String>,
}

fn audit_block_forks(block: &syn::Block, out: &mut FnForksAudit) {
    for stmt in &block.stmts {
        audit_stmt_forks(stmt, out);
    }
}

fn audit_stmt_forks(stmt: &syn::Stmt, out: &mut FnForksAudit) {
    match stmt {
        syn::Stmt::Local(local) => {
            if let Some(init) = &local.init {
                if is_command_ctor(&init.expr) {
                    if let syn::Pat::Ident(pi) = &local.pat {
                        out.cmd_vars.insert(pi.ident.to_string());
                    } else if let syn::Pat::Type(pt) = &local.pat
                        && let syn::Pat::Ident(pi) = &*pt.pat
                    {
                        out.cmd_vars.insert(pi.ident.to_string());
                    }
                }
                audit_expr_forks(&init.expr, out);
                if let Some((_, diverge)) = &init.diverge {
                    audit_expr_forks(diverge, out);
                }
            }
        }
        syn::Stmt::Expr(expr, _) => audit_expr_forks(expr, out),
        syn::Stmt::Item(_) | syn::Stmt::Macro(_) => {}
    }
}

fn audit_expr_forks(expr: &syn::Expr, out: &mut FnForksAudit) {
    match expr {
        syn::Expr::Call(call) => {
            if let syn::Expr::Path(p) = &*call.func {
                let segs: Vec<String> = p
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                if segs.len() >= 2
                    && segs[segs.len() - 2] == "Command"
                    && segs[segs.len() - 1] == "new"
                {
                    out.cmd_news += 1;
                }
            }
            if is_forks_guard_call(call) {
                out.guard_calls += 1;
            }
            audit_expr_forks(&call.func, out);
            for arg in &call.args {
                audit_expr_forks(arg, out);
            }
        }
        syn::Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            if matches!(m.as_str(), "spawn" | "output" | "status") {
                let on_cmd = is_command_ctor(&mc.receiver)
                    || root_ident_of(&mc.receiver).is_some_and(|id| out.cmd_vars.contains(&id));
                if on_cmd {
                    out.direct_methods.push(format!(".{m}()"));
                }
            }
            audit_expr_forks(&mc.receiver, out);
            for arg in &mc.args {
                audit_expr_forks(arg, out);
            }
        }
        syn::Expr::Block(b) => audit_block_forks(&b.block, out),
        syn::Expr::Async(a) => audit_block_forks(&a.block, out),
        syn::Expr::Unsafe(u) => audit_block_forks(&u.block, out),
        syn::Expr::Loop(l) => audit_block_forks(&l.body, out),
        syn::Expr::While(w) => {
            audit_expr_forks(&w.cond, out);
            audit_block_forks(&w.body, out);
        }
        syn::Expr::ForLoop(f) => {
            audit_expr_forks(&f.expr, out);
            audit_block_forks(&f.body, out);
        }
        syn::Expr::If(i) => {
            audit_expr_forks(&i.cond, out);
            audit_block_forks(&i.then_branch, out);
            if let Some((_, eb)) = &i.else_branch {
                audit_expr_forks(eb, out);
            }
        }
        syn::Expr::Match(m) => {
            audit_expr_forks(&m.expr, out);
            for arm in &m.arms {
                audit_expr_forks(&arm.body, out);
            }
        }
        syn::Expr::Closure(c) => audit_expr_forks(&c.body, out),
        syn::Expr::Let(l) => audit_expr_forks(&l.expr, out),
        syn::Expr::Assign(a) => {
            audit_expr_forks(&a.left, out);
            audit_expr_forks(&a.right, out);
        }
        syn::Expr::Binary(b) => {
            audit_expr_forks(&b.left, out);
            audit_expr_forks(&b.right, out);
        }
        syn::Expr::Unary(u) => audit_expr_forks(&u.expr, out),
        syn::Expr::Reference(r) => audit_expr_forks(&r.expr, out),
        syn::Expr::Paren(p) => audit_expr_forks(&p.expr, out),
        syn::Expr::Try(t) => audit_expr_forks(&t.expr, out),
        syn::Expr::Await(a) => audit_expr_forks(&a.base, out),
        syn::Expr::Return(r) => {
            if let Some(e) = &r.expr {
                audit_expr_forks(e, out);
            }
        }
        syn::Expr::Tuple(t) => {
            for e in &t.elems {
                audit_expr_forks(e, out);
            }
        }
        syn::Expr::Array(a) => {
            for e in &a.elems {
                audit_expr_forks(e, out);
            }
        }
        syn::Expr::Struct(s) => {
            for f in &s.fields {
                audit_expr_forks(&f.expr, out);
            }
            if let Some(rest) = &s.rest {
                audit_expr_forks(rest, out);
            }
        }
        syn::Expr::Field(f) => audit_expr_forks(&f.base, out),
        syn::Expr::Index(i) => {
            audit_expr_forks(&i.expr, out);
            audit_expr_forks(&i.index, out);
        }
        syn::Expr::Cast(c) => audit_expr_forks(&c.expr, out),
        _ => {}
    }
}

fn audit_fn_forks(
    rel: &str,
    name: &str,
    sig: &syn::Signature,
    block: &syn::Block,
    findings: &mut Vec<String>,
) {
    let mut audit = FnForksAudit::default();
    audit_block_forks(block, &mut audit);
    for method in &audit.direct_methods {
        findings.push(format!(
            "{rel}::{name} calls Command{method} directly instead of sw_forks::spawn_tokio / sw_forks::output_std"
        ));
    }
    if audit.cmd_news > 0 && !returns_command(&sig.output) && audit.guard_calls < audit.cmd_news {
        findings.push(format!(
            "{rel}::{name} constructs {} Command::new(...) call(s) but routes only {} through sw_forks::spawn_tokio / sw_forks::output_std",
            audit.cmd_news, audit.guard_calls
        ));
    }
    for stmt in &block.stmts {
        if let syn::Stmt::Item(item) = stmt {
            walk_item_forks(rel, item, findings);
        }
    }
}

fn walk_item_forks(rel: &str, item: &syn::Item, findings: &mut Vec<String>) {
    match item {
        syn::Item::Fn(f) => {
            audit_fn_forks(rel, &f.sig.ident.to_string(), &f.sig, &f.block, findings);
        }
        syn::Item::Impl(imp) => {
            for ii in &imp.items {
                if let syn::ImplItem::Fn(m) = ii {
                    audit_fn_forks(rel, &m.sig.ident.to_string(), &m.sig, &m.block, findings);
                }
            }
        }
        syn::Item::Trait(tr) => {
            for ti in &tr.items {
                if let syn::TraitItem::Fn(m) = ti
                    && let Some(block) = &m.default
                {
                    audit_fn_forks(rel, &m.sig.ident.to_string(), &m.sig, block, findings);
                }
            }
        }
        syn::Item::Mod(m) => {
            if let Some((_, items)) = &m.content {
                for sub in items {
                    walk_item_forks(rel, sub, findings);
                }
            }
        }
        _ => {}
    }
}

fn check_forks_guard_source(rel: &str, text: &str) -> Vec<String> {
    if !text.contains("Command::new") {
        return Vec::new();
    }
    let Ok(file) = syn::parse_file(text) else {
        return vec![format!("{rel} failed to parse for forks_guard audit")];
    };
    let mut findings = Vec::new();
    for item in &file.items {
        walk_item_forks(rel, item, &mut findings);
    }
    findings
}

#[test]
fn every_guarded_crate_spawns_through_forks_guard() -> Result<()> {
    let ws = Workspace::load()?;
    let members = ws.member_names();
    let mut findings = Vec::new();
    for name in &ws.boundary.forks_guard.crates {
        if !members.contains(name) {
            findings.push(format!(
                "forks_guard names {name}, which is not a workspace member"
            ));
            continue;
        }
        let Some(pkg) = ws.members().find(|p| p.name == *name) else {
            continue;
        };
        let src = pkg
            .manifest_path
            .parent()
            .unwrap_or(Path::new("."))
            .join("src");
        let mut stack = vec![src];
        while let Some(dir) = stack.pop() {
            if !dir.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(&dir)? {
                let path = entry?.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                    if path.file_name().and_then(|s| s.to_str()) == Some("lib.rs")
                        && pkg.name == "swd"
                    {
                        continue;
                    }
                    let rel = path
                        .strip_prefix(&ws.root)
                        .unwrap_or(&path)
                        .display()
                        .to_string();
                    let text = std::fs::read_to_string(&path)?;
                    findings.extend(check_forks_guard_source(&rel, &text));
                }
            }
        }
    }
    report(
        "forks_guard: every guarded crate routes Command::new through sw-forks",
        findings,
    )
}

#[test]
fn planted_forks_guard_violation_fails() {
    let mixed_same_file = r#"
        fn safe() {
            let mut ok_cmd = tokio::process::Command::new("echo");
            let _ = sw_forks::spawn_tokio(&mut ok_cmd);
        }
        fn leak_alt_binding() {
            let mut c = tokio::process::Command::new("echo");
            let _ = c.spawn();
        }
        fn leak_status() {
            let _ = std::process::Command::new("echo").status();
        }
        fn mixed_single_fn() {
            let mut first = tokio::process::Command::new("echo");
            let _ = sw_forks::spawn_tokio(&mut first);
            let mut second = std::process::Command::new("true");
            let _ = second.output();
        }
    "#;
    let findings = check_forks_guard_source("daemon/example/src/mixed.rs", mixed_same_file);
    assert!(
        findings
            .iter()
            .any(|f| f.contains("leak_alt_binding") && f.contains(".spawn()")),
        "alternative binding .spawn() must fail: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("leak_status") && f.contains(".status()")),
        "chained Command::new().status() must fail: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("mixed_single_fn") && f.contains(".output()")),
        "mixed guarded + direct .output() in one fn must fail: {findings:?}"
    );

    let good = r#"
        fn make_cmd() -> tokio::process::Command {
            tokio::process::Command::new("busctl")
        }
        fn safe(resp: &HttpResp) {
            let _ = resp.status();
            let mut c = tokio::process::Command::new("echo");
            let _ = sw_forks::spawn_tokio(&mut c);
        }
    "#;
    let ok = check_forks_guard_source("daemon/example/src/good.rs", good);
    assert!(ok.is_empty(), "expected clean guard usage to pass: {ok:?}");
}

/// The fan-in ratchet's findings: for each budgeted crate, the number of workspace packages
/// whose resolved dependency graph names it against its budget. Over budget fails, and so does
/// under: a budget that no longer matches its count is one nobody lowered, and the slack would
/// hide the next new edge.
fn fan_in_findings(
    budgets: &BTreeMap<String, usize>,
    counts: &BTreeMap<String, usize>,
) -> Vec<String> {
    let mut findings = Vec::new();
    for (name, budget) in budgets {
        let Some(count) = counts.get(name).copied() else {
            findings.push(format!(
                "[fan_in] names {name}, which no workspace package depends on in cargo metadata"
            ));
            continue;
        };
        if count > *budget {
            findings.push(format!(
                "{name} has {count} workspace dependants in cargo metadata, past its [fan_in] budget of {budget}; \
                 a new edge onto it is a reviewed change to boundary.toml, so raise the budget only with its reason"
            ));
        } else if count < *budget {
            findings.push(format!(
                "{name} has {count} workspace dependants in cargo metadata, below its [fan_in] budget of {budget}; \
                 lower the budget to {count}"
            ));
        }
    }
    findings
}

/// The number of workspace packages that name each member through a resolved dependency edge,
/// counting each dependant once however many dependency kinds reach it.
fn fan_in_counts(metadata: &Metadata) -> BTreeMap<String, usize> {
    let members: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();
    let names: BTreeMap<&str, &str> = metadata
        .packages
        .iter()
        .map(|package| (package.id.as_str(), package.name.as_str()))
        .collect();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for node in &metadata.resolve.nodes {
        if !members.contains(node.id.as_str()) {
            continue;
        }
        for dependency in &node.deps {
            if !members.contains(dependency.pkg.as_str()) {
                continue;
            }
            if let Some(name) = names.get(dependency.pkg.as_str()) {
                *counts.entry((*name).to_owned()).or_default() += 1;
            }
        }
    }
    counts
}

#[test]
fn every_budgeted_crate_keeps_its_fan_in() -> Result<()> {
    let ws = Workspace::load()?;
    let findings = fan_in_findings(&ws.boundary.fan_in, &fan_in_counts(&ws.metadata));
    report("the fan-in ratchet", findings)
}

#[test]
fn a_planted_fan_in_overrun_fails() {
    let budgets = |pairs: &[(&str, usize)]| -> BTreeMap<String, usize> {
        pairs
            .iter()
            .map(|(name, budget)| ((*name).to_owned(), *budget))
            .collect()
    };
    let counts = |pairs: &[(&str, usize)]| -> BTreeMap<String, usize> {
        pairs
            .iter()
            .map(|(name, count)| ((*name).to_owned(), *count))
            .collect()
    };
    let actual = counts(&[("sw-digest", 2)]);

    let exact = fan_in_findings(&budgets(&[("sw-digest", 2)]), &actual);
    assert!(
        exact.is_empty(),
        "a budget at its count must pass: {exact:?}"
    );

    let grown = fan_in_findings(&budgets(&[("sw-digest", 1)]), &actual);
    assert!(
        grown.iter().any(|f| f.contains("past its [fan_in] budget")),
        "a crate with more dependants than its budget must fail: {grown:?}"
    );

    let slack = fan_in_findings(&budgets(&[("sw-digest", 3)]), &actual);
    assert!(
        slack
            .iter()
            .any(|f| f.contains("below its [fan_in] budget")),
        "a budget above its count must fail so the slack cannot hide a new edge: {slack:?}"
    );

    let unknown = fan_in_findings(&budgets(&[("sw-nowhere", 0)]), &actual);
    assert!(
        unknown
            .iter()
            .any(|f| f.contains("no workspace package depends on")),
        "a budget for a crate no package depends on must fail: {unknown:?}"
    );
}

/// Whether the item's attributes make it test-only: `#[cfg(test)]` or `#[cfg(all(test, ...))]`.
/// `#[cfg(any(test, feature = "json"))]` is not one, since the item compiles whenever the
/// other arm holds, and reading the words alone would call `digest_value` test-only.
fn is_test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let syn::Meta::List(list) = &attr.meta else {
            return false;
        };
        list.parse_args::<syn::Meta>()
            .is_ok_and(|meta| meta_is_test_only(&meta))
    })
}

/// `test`, or `all(...)` with a `test` arm. `any(...)` and `not(...)` are not test-only.
fn meta_is_test_only(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(path) => path.is_ident("test"),
        syn::Meta::List(list) if list.path.is_ident("all") => list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .is_ok_and(|metas| metas.iter().any(meta_is_test_only)),
        _ => false,
    }
}

/// The canonical qualified path of `symbol` from its owner file: the owning package's crate
/// name and the module path under `src/`, as in `sw_store::durable::replace_private` or
/// `sw_digest::digest_value` for a `src/lib.rs` owner.
fn canonical_owner_path(ws: &Workspace, owner: &str, symbol: &str) -> String {
    let mut segments = Vec::new();
    let owner_path = Path::new(owner);
    if let Some(package) = ws.members().find(|package| {
        package
            .manifest_path
            .parent()
            .and_then(|dir| dir.strip_prefix(&ws.root).ok())
            .is_some_and(|dir| owner_path.starts_with(dir))
    }) {
        segments.push(package.name.replace('-', "_"));
    }
    if let Some((_, after_src)) = owner.split_once("/src/")
        && let Some(stem) = after_src.strip_suffix(".rs")
    {
        let mut parts: Vec<&str> = stem.split('/').collect();
        if matches!(parts.last(), Some(&"lib") | Some(&"mod")) {
            parts.pop();
        }
        segments.extend(parts.into_iter().map(str::to_owned));
    }
    segments.push(symbol.to_owned());
    segments.join("::")
}

/// Whether a copy's body only delegates to the owner: one expression, wrapping nothing but a
/// call to the owner's canonical path, as sw-vpn-host's
/// `sw_store::durable::replace_private(..).map_err(..)`. A call to an unrelated
/// `other::replace_private(..)` or a chained `.replace_private()` is not the owner.
fn delegates_to_owner(item: &syn::ItemFn, canonical: &str, name: &str, text: &str) -> bool {
    let [syn::Stmt::Expr(expr, None)] = item.block.stmts.as_slice() else {
        return false;
    };
    calls_the_owner(expr, canonical, name, text)
}

/// Whether `expr` is a call to exactly `canonical` (or to `name`, when the file imports
/// `canonical`), wrapped in at most a conversion of its own result: a method call, a field
/// access, `?`, `await` or parentheses.
fn calls_the_owner(expr: &syn::Expr, canonical: &str, name: &str, text: &str) -> bool {
    match expr {
        syn::Expr::Call(call) => match call.func.as_ref() {
            syn::Expr::Path(path) if path.qself.is_none() => {
                let called = path
                    .path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::");
                called == canonical || (called == name && imports_canonical(text, canonical))
            }
            _ => false,
        },
        syn::Expr::MethodCall(call) => calls_the_owner(&call.receiver, canonical, name, text),
        syn::Expr::Field(field) => calls_the_owner(&field.base, canonical, name, text),
        syn::Expr::Try(attempt) => calls_the_owner(&attempt.expr, canonical, name, text),
        syn::Expr::Await(awaited) => calls_the_owner(&awaited.base, canonical, name, text),
        syn::Expr::Paren(paren) => calls_the_owner(&paren.expr, canonical, name, text),
        syn::Expr::Group(group) => calls_the_owner(&group.expr, canonical, name, text),
        syn::Expr::Reference(reference) => calls_the_owner(&reference.expr, canonical, name, text),
        _ => false,
    }
}

/// Whether `text` imports `canonical` by name, so a bare call to the function is still the
/// owner's.
fn imports_canonical(text: &str, canonical: &str) -> bool {
    text.contains(&format!("use {canonical};")) || text.contains(&format!("use {canonical} as "))
}

/// One `fn <owned name>` definition found in a file, and whether that definition only delegates
/// to the owner. Each definition is judged on its own, so a delegating wrapper does not exempt
/// a second hand-rolled copy in the same file.
struct OwnerDefinition {
    rel: String,
    delegates: bool,
}

/// The single-owner ratchet's findings over `(relative path, source)` pairs: a function the
/// owner file does not define, a copy of it anywhere else that neither delegates nor is listed
/// as debt, and an exception whose copy is gone.
fn single_owner_findings(
    owners: &BTreeMap<String, String>,
    canonicals: &BTreeMap<String, String>,
    exceptions: &BTreeMap<String, BTreeMap<String, String>>,
    files: &[(String, String)],
) -> Vec<String> {
    let mut findings = Vec::new();
    let mut definitions: BTreeMap<String, Vec<OwnerDefinition>> = BTreeMap::new();
    for (rel, text) in files {
        // A cheap prefilter: the AST walk below decides, and generics make `fn f(` miss.
        if !owners
            .keys()
            .any(|name| text.contains(&format!("fn {name}")))
        {
            continue;
        }
        let Ok(parsed) = syn::parse_file(text) else {
            findings.push(format!("{rel} failed to parse for the single-owner audit"));
            continue;
        };
        for item in &parsed.items {
            collect_owner_definitions(rel, text, item, owners, canonicals, &mut definitions);
        }
    }
    for (name, owner) in owners {
        let Some(found) = definitions.get(name.as_str()) else {
            findings.push(format!(
                "[single_owner] says {name} lives in {owner}, which defines no `fn {name}(`"
            ));
            continue;
        };
        if !found.iter().any(|definition| definition.rel == *owner) {
            let defining = found
                .iter()
                .map(|definition| definition.rel.as_str())
                .collect::<BTreeSet<_>>();
            findings.push(format!(
                "[single_owner] says {name} lives in {owner}, but only {} defines it",
                defining.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    for (name, found) in &definitions {
        let Some(owner) = owners.get(name) else {
            continue;
        };
        for definition in found.iter().filter(|definition| definition.rel != *owner) {
            if exceptions
                .get(&definition.rel)
                .is_some_and(|by_name| by_name.contains_key(name))
            {
                continue;
            }
            if definition.delegates {
                continue;
            }
            findings.push(format!(
                "{} defines `fn {name}(`, which {owner} owns; call the owner's copy, or \
                 delegate to it in one expression",
                definition.rel
            ));
        }
    }
    for (rel, by_name) in exceptions {
        for name in by_name.keys() {
            let stale = !definitions
                .get(name)
                .is_some_and(|found| found.iter().any(|definition| definition.rel == *rel));
            if stale {
                findings.push(format!(
                    "[single_owner_exceptions] lists {name} in {rel}, which defines no such copy; \
                     delete the entry"
                ));
            }
        }
    }
    findings
}

/// Adds the free functions `item` and its nested modules define, skipping test-only items. Each
/// definition records whether its own body delegates to the canonical owner.
fn collect_owner_definitions(
    rel: &str,
    text: &str,
    item: &syn::Item,
    owners: &BTreeMap<String, String>,
    canonicals: &BTreeMap<String, String>,
    definitions: &mut BTreeMap<String, Vec<OwnerDefinition>>,
) {
    match item {
        syn::Item::Fn(function) => {
            let name = function.sig.ident.to_string();
            if owners.contains_key(&name) && !is_test_only(&function.attrs) {
                let delegates = canonicals
                    .get(&name)
                    .is_some_and(|canonical| delegates_to_owner(function, canonical, &name, text));
                definitions.entry(name).or_default().push(OwnerDefinition {
                    rel: rel.to_owned(),
                    delegates,
                });
            }
        }
        syn::Item::Mod(module) => {
            if is_test_only(&module.attrs) {
                return;
            }
            if let Some((_, items)) = &module.content {
                for sub in items {
                    collect_owner_definitions(rel, text, sub, owners, canonicals, definitions);
                }
            }
        }
        _ => {}
    }
}

#[test]
fn every_owned_function_has_one_owner() -> Result<()> {
    let ws = Workspace::load()?;
    ensure!(
        !ws.boundary.single_owner.is_empty(),
        "[single_owner] is empty, so the check proves nothing"
    );
    let mut files = Vec::new();
    for package in ws.members() {
        let Some(dir) = package.manifest_path.parent() else {
            continue;
        };
        let src = dir.join("src");
        if !src.is_dir() {
            continue;
        }
        for path in rust_files(&src)? {
            let rel = path
                .strip_prefix(&ws.root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            files.push((rel, text));
        }
    }
    let canonicals: BTreeMap<String, String> = ws
        .boundary
        .single_owner
        .iter()
        .map(|(symbol, owner)| (symbol.clone(), canonical_owner_path(&ws, owner, symbol)))
        .collect();
    let findings = single_owner_findings(
        &ws.boundary.single_owner,
        &canonicals,
        &ws.boundary.single_owner_exceptions,
        &files,
    );
    report("the single-owner ratchet", findings)
}

#[test]
fn a_planted_single_owner_duplicate_fails() {
    let owners = BTreeMap::from([(
        "replace_private".to_owned(),
        "core/store/src/durable.rs".to_owned(),
    )]);
    let exceptions = BTreeMap::new();
    let canonicals = BTreeMap::from([(
        "replace_private".to_owned(),
        "sw_store::durable::replace_private".to_owned(),
    )]);
    let files = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
            .collect()
    };

    let owner_only = files(&[(
        "core/store/src/durable.rs",
        "pub fn replace_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> { write(path, bytes) }",
    )]);
    let clean = single_owner_findings(&owners, &canonicals, &exceptions, &owner_only);
    assert!(clean.is_empty(), "the owner alone must pass: {clean:?}");

    let delegating = files(&[
        (
            "core/store/src/durable.rs",
            "pub fn replace_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> { write(path, bytes) }",
        ),
        (
            "daemon/vpn-host/src/io.rs",
            "pub fn replace_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {\n    sw_store::durable::replace_private(path, bytes).map_err(std::io::Error::other)\n}",
        ),
    ]);
    let wrapper = single_owner_findings(&owners, &canonicals, &exceptions, &delegating);
    assert!(
        wrapper.is_empty(),
        "a one-expression delegating wrapper must pass: {wrapper:?}"
    );

    let duplicated = files(&[
        (
            "core/store/src/durable.rs",
            "pub fn replace_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> { write(path, bytes) }",
        ),
        (
            "daemon/swd/src/approvals.rs",
            "pub(crate) fn replace_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {\n    let mut temporary = NamedTempFile::new_in(dir)?;\n    temporary.persist(path)\n}",
        ),
    ]);
    let copies = single_owner_findings(&owners, &canonicals, &exceptions, &duplicated);
    assert!(
        copies
            .iter()
            .any(|f| f.contains("daemon/swd/src/approvals.rs") && f.contains("replace_private")),
        "a second implementation must fail: {copies:?}"
    );

    let tests_only = files(&[
        (
            "core/store/src/durable.rs",
            "pub fn replace_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> { write(path, bytes) }",
        ),
        (
            "daemon/swd/src/approvals.rs",
            "#[cfg(test)]\nmod tests {\n    fn replace_private(path: &Path) {}\n}",
        ),
    ]);
    let tests = single_owner_findings(&owners, &canonicals, &exceptions, &tests_only);
    assert!(
        tests.is_empty(),
        "a copy inside #[cfg(test)] is not an owner: {tests:?}"
    );

    let missing = files(&[("daemon/swd/src/approvals.rs", "pub fn other() {}")]);
    let absent = single_owner_findings(&owners, &canonicals, &exceptions, &missing);
    assert!(
        absent.iter().any(|f| f.contains("defines no `fn")),
        "a listed owner that defines nothing must fail: {absent:?}"
    );

    let listed = BTreeMap::from([(
        "daemon/swd/src/approvals.rs".to_owned(),
        BTreeMap::from([("replace_private".to_owned(), "debt".to_owned())]),
    )]);
    let excused = single_owner_findings(&owners, &canonicals, &listed, &duplicated);
    assert!(
        excused.is_empty(),
        "a listed debt copy passes until it is migrated: {excused:?}"
    );

    let stale = single_owner_findings(&owners, &canonicals, &listed, &owner_only);
    assert!(
        stale.iter().any(|f| f.contains("defines no such copy")),
        "an exception whose copy is gone must fail: {stale:?}"
    );

    // One delegating wrapper must not exempt a second hand-rolled copy in the same file.
    let mixed = files(&[
        (
            "core/store/src/durable.rs",
            "pub fn replace_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> { write(path, bytes) }",
        ),
        (
            "daemon/vpn-host/src/io.rs",
            "pub fn replace_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {\n    sw_store::durable::replace_private(path, bytes).map_err(std::io::Error::other)\n}\n\npub(crate) fn replace_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {\n    let mut temporary = NamedTempFile::new_in(dir)?;\n    temporary.persist(path)\n}",
        ),
    ]);
    let mixed_findings = single_owner_findings(&owners, &canonicals, &exceptions, &mixed);
    assert!(
        mixed_findings
            .iter()
            .any(|f| f.contains("daemon/vpn-host/src/io.rs") && f.contains("replace_private")),
        "a delegating wrapper must not exempt a second hand-rolled copy: {mixed_findings:?}"
    );

    // A same-named call through a non-canonical path is not delegation.
    let fake = files(&[
        (
            "core/store/src/durable.rs",
            "pub fn replace_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> { write(path, bytes) }",
        ),
        (
            "daemon/vpn-host/src/io.rs",
            "pub fn replace_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {\n    other::replace_private(path, bytes)\n}",
        ),
    ]);
    let fake_findings = single_owner_findings(&owners, &canonicals, &exceptions, &fake);
    assert!(
        fake_findings
            .iter()
            .any(|f| f.contains("daemon/vpn-host/src/io.rs") && f.contains("replace_private")),
        "a call to other::replace_private must not count as delegation: {fake_findings:?}"
    );
}

/// Checks a manifest's shipped profile: `[profile.dist]` (with what it inherits) must stay
/// stripped, optimised and symbol-free, and no `[profile.dist.package.*]` override may put
/// symbols back or turn optimisation off.
fn check_dist_profile(manifest_src: &str) -> Result<(), String> {
    let manifest: toml::Table = toml::from_str(manifest_src).map_err(|e| e.to_string())?;
    let profiles = manifest
        .get("profile")
        .and_then(|profile| profile.as_table())
        .ok_or_else(|| "Cargo.toml has no [profile] table".to_owned())?;
    let dist = profiles
        .get("dist")
        .and_then(|profile| profile.as_table())
        .ok_or_else(|| "Cargo.toml has no [profile.dist] table".to_owned())?;
    let mut settings: BTreeMap<&str, &toml::Value> = BTreeMap::new();
    if let Some(base) = dist.get("inherits").and_then(|value| value.as_str())
        && let Some(table) = profiles.get(base).and_then(|profile| profile.as_table())
    {
        for (key, value) in table {
            settings.insert(key.as_str(), value);
        }
    }
    for (key, value) in dist {
        settings.insert(key.as_str(), value);
    }
    let mut findings = Vec::new();
    for (key, want) in [
        ("strip", toml::Value::Boolean(true)),
        ("lto", toml::Value::Boolean(true)),
        ("debug", toml::Value::Boolean(false)),
    ] {
        match settings.get(key) {
            Some(found) if **found == want => {}
            Some(found) => findings.push(format!(
                "[profile.dist] sets {key} = {found}, not {want}: the shipped profile must keep it"
            )),
            None => findings.push(format!(
                "[profile.dist] sets no {key}, and neither does the profile it inherits; it must be {want}"
            )),
        }
    }
    if let Some(packages) = dist.get("package").and_then(|packages| packages.as_table()) {
        for (package, override_table) in packages {
            let Some(override_table) = override_table.as_table() else {
                findings.push(format!("[profile.dist.package.{package}] is not a table"));
                continue;
            };
            for (key, value) in override_table {
                let weakened = match key.as_str() {
                    "strip" => value.as_bool() == Some(false) || value.as_str() == Some("none"),
                    "debug" => match value {
                        toml::Value::Boolean(flag) => *flag,
                        toml::Value::Integer(level) => *level != 0,
                        toml::Value::String(level) => level == "full" || level == "limited",
                        _ => false,
                    },
                    "opt-level" => value.as_integer() == Some(0) || value.as_str() == Some("0"),
                    _ => false,
                };
                if weakened {
                    findings.push(format!(
                        "[profile.dist.package.{package}] sets {key} = {value}: a package override must not weaken the shipped profile"
                    ));
                }
            }
        }
    }
    if findings.is_empty() {
        Ok(())
    } else {
        Err(findings.join("; "))
    }
}

/// The shipped profile's settings a dev shortcut must never weaken: `strip` and `debug` decide
/// whether symbols ship, and `lto` decides whether the release is optimised across crates.
/// `[profile.dist]` inherits `[profile.release]`, so a setting it does not repeat comes from
/// there.
#[test]
fn the_dist_profile_stays_stripped_optimised_and_symbol_free() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let root = root.canonicalize().context("the repository root")?;
    let src =
        std::fs::read_to_string(root.join("Cargo.toml")).context("reading the root Cargo.toml")?;
    report(
        "the dist profile",
        check_dist_profile(&src).err().into_iter().collect(),
    )
}

#[test]
fn a_dist_package_override_cannot_put_symbols_back() {
    let planted = "[profile.dist]\nstrip = true\nlto = true\ndebug = false\n\n\
                   [profile.dist.package.sw-guestd]\nstrip = false\n";
    let err = check_dist_profile(planted)
        .expect_err("a package override that sets strip = false must fail");
    assert!(
        err.contains("sw-guestd"),
        "the finding must name the package: {err}"
    );
    assert!(
        err.contains("strip"),
        "the finding must name the setting: {err}"
    );
}
