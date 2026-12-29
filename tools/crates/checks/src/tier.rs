//! Core types, constants, and module/crate helpers for check-tier planning.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

/// One of the quick check tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tier {
    /// Inner-loop tier: compile and unit-test only the changed crates and Go packages.
    Check,
    /// Few-minute check for every change.
    Smoke,
    /// Check for a finished feature: smoke plus sweep files, gates, and scorecard lines.
    Targeted,
}

impl Tier {
    /// Returns the tier's CLI/plan string name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Smoke => "smoke",
            Self::Targeted => "targeted",
        }
    }

    /// Parses a tier name from CLI arguments.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "check" => Some(Self::Check),
            "smoke" => Some(Self::Smoke),
            "targeted" => Some(Self::Targeted),
            _ => None,
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Execution group controlling phase ordering and Cargo lock isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Group {
    /// Cheap checks: shell syntax, shellcheck, structural rules, spelling, rustfmt, registers.
    First,
    /// Cargo compile, clippy, and test steps.
    Rust,
    /// Go build, vet, test, and lint steps.
    Go,
    /// Make targets, sweeps, and the scorecard chain.
    Last,
}

impl Group {
    /// Returns the group's string name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Last => "last",
        }
    }
}

impl fmt::Display for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Groups in execution phase order; groups within one phase run in parallel.
pub const PHASES: &[&[Group]] = &[&[Group::First], &[Group::Rust, Group::Go], &[Group::Last]];

/// One integration test target of a crate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TestTarget {
    /// Target name.
    pub name: String,
    /// Source path relative to repository root.
    pub path: String,
    /// Required Cargo features to compile this target.
    pub required_features: Vec<String>,
}

/// One member of the Rust workspace, read from `cargo metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Crate {
    /// Package name.
    pub name: String,
    /// Crate directory relative to repository root (slash-separated).
    pub dir: String,
    /// Normal/build workspace dependencies.
    pub deps: Vec<String>,
    /// Dev workspace dependencies.
    pub dev_deps: Vec<String>,
    /// Whether the crate has a lib or rlib target.
    pub lib: bool,
    /// Declared features excluding `default`.
    pub features: Vec<String>,
    /// Integration test targets.
    pub tests: Vec<TestTarget>,
}

/// One Go package, read from `go list`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Package {
    /// Go import path.
    pub path: String,
    /// Directory relative to repository root (slash-separated).
    pub dir: String,
    /// Combined imports, test imports, and xtest imports.
    pub imports: Vec<String>,
    /// All transitive build dependencies.
    pub deps: Vec<String>,
}

/// One Go module in this repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoModule {
    /// Module root directory relative to repository root.
    pub dir: &'static str,
    /// Go module import path.
    pub path: &'static str,
}

/// CLI Go module path.
pub const CLI_MODULE: &str = "github.com/fairly-certain/somewhere/clients/cli";
/// Runtime Go module path.
pub const RUNTIME_MODULE: &str = "github.com/fairly-certain/somewhere/runtime";
/// Tools Go module path.
pub const TOOLS_MODULE: &str = "github.com/fairly-certain/somewhere/tools";

/// All Go modules in deterministic order.
pub const GO_MODULES: &[GoModule] = &[
    GoModule {
        dir: "clients/cli",
        path: CLI_MODULE,
    },
    GoModule {
        dir: "runtime",
        path: RUNTIME_MODULE,
    },
    GoModule {
        dir: "tools",
        path: TOOLS_MODULE,
    },
];

/// Returns modules depending on `mod_dir` (including `mod_dir` itself).
pub(crate) fn go_module_dependants(mod_dir: &str) -> &'static [&'static str] {
    match mod_dir {
        "clients/cli" => &["clients/cli", "runtime", "tools"],
        "runtime" => &["runtime"],
        "tools" => &["tools"],
        _ => &[],
    }
}

/// Pinned tool versions and host capabilities.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tools {
    /// Pinned `golangci-lint` version.
    pub golangci_lint: String,
    /// Pinned `typos` version.
    pub typos: String,
    /// Pinned `ast-grep` version.
    pub ast_grep: String,
    /// Whether `shellcheck` is available on `PATH`.
    pub shellcheck: bool,
    /// Path to `bun`, or empty when unavailable.
    pub bun: String,
}

/// Filesystem existence predicate.
pub type ExistsFn<'a> = &'a dyn Fn(&str) -> bool;
/// Directory listing predicate.
pub type ReadDirFn<'a> = &'a dyn Fn(&str) -> Option<Vec<String>>;

/// Inputs from which a check plan is chosen.
#[derive(Default)]
pub struct Inputs<'a> {
    /// Human-readable description of the merge base.
    pub base: String,
    /// Repository-relative changed file paths (including deleted files).
    pub changed: Vec<String>,
    /// Optional predicate returning true when a repo-relative path is a regular file.
    pub exists: Option<ExistsFn<'a>>,
    /// Optional predicate returning entry names inside a repo-relative directory.
    pub read_dir: Option<ReadDirFn<'a>>,
    /// `CARGO_TARGET_DIR`, defaulting to `target` when empty.
    pub cargo_target_dir: String,
    /// Workspace crates from `cargo metadata`.
    pub crates: Vec<Crate>,
    /// Go packages from `go list`.
    pub packages: Vec<Package>,
    /// Operating system name (`linux`, `darwin`, ...).
    pub goos: String,
    /// Tool versions and host availability.
    pub tools: Tools,
    /// Go test timing table from `gotimes.json`.
    pub go_times: std::collections::BTreeMap<String, crate::gotimes::GoTime>,
    /// Whether `SOMEWHERE_SMOKE_FULL_IMPORTERS=1`.
    pub full_importers: bool,
    /// Dep-info snapshot for `tests/`-only narrowing in targeted.
    pub dep_info: Option<crate::narrow::DepInfo>,
    /// Parsed `Cargo.lock` change for lock-only narrowing in targeted.
    pub lock: Option<crate::narrow::LockChange>,
    /// Reason `Cargo.lock` could not be narrowed, when applicable.
    pub lock_why: String,
}

impl fmt::Debug for Inputs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inputs")
            .field("base", &self.base)
            .field("changed", &self.changed)
            .field("cargo_target_dir", &self.cargo_target_dir)
            .field("crates_len", &self.crates.len())
            .field("packages_len", &self.packages.len())
            .field("goos", &self.goos)
            .field("tools", &self.tools)
            .field("full_importers", &self.full_importers)
            .field("lock_why", &self.lock_why)
            .finish()
    }
}

/// One command step of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Short reason why this step runs.
    pub why: String,
    /// Working directory relative to repo root (`""` for root).
    pub dir: String,
    /// Extra environment entries (`KEY=VALUE`).
    pub env: Vec<String>,
    /// Command and arguments.
    pub args: Vec<String>,
    /// Execution group.
    pub group: Group,
    /// Whether failure stops all remaining steps.
    pub critical: bool,
    /// Chain name for serial dependency skipping.
    pub chain: String,
    /// Whether this step may run concurrently with sibling concurrent steps in the same batch.
    pub concurrent: bool,
}

impl Step {
    /// Returns `"critical"` or `"collect"`.
    pub const fn kind(&self) -> &'static str {
        if self.critical { "critical" } else { "collect" }
    }

    /// Formats the step as a shell command line matching Go's `Step.Command()`.
    pub fn command(&self) -> String {
        let mut parts = Vec::with_capacity(self.env.len() + self.args.len());
        for entry in &self.env {
            if let Some((k, v)) = entry.split_once('=') {
                parts.push(format!("{k}={}", shell_quote(v)));
            } else {
                parts.push(shell_quote(entry));
            }
        }
        for arg in &self.args {
            parts.push(shell_quote(arg));
        }
        let line = parts.join(" ");
        if self.dir.is_empty() {
            line
        } else {
            format!("(cd {} && {line})", self.dir)
        }
    }
}

fn shell_quote(v: &str) -> String {
    if v.is_empty()
        || v.chars().any(|c| {
            matches!(
                c,
                ' ' | '\'' | '"' | '$' | '*' | '?' | '|' | '&' | ';' | '<' | '>' | '(' | ')' | '^'
            )
        })
    {
        format!("'{}'", v.replace('\'', r"'\''"))
    } else {
        v.to_owned()
    }
}

/// A check tier's complete plan for a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Tier for which this plan was built.
    pub tier: Tier,
    /// Explanation lines printed before the steps.
    pub said: Vec<String>,
    /// Ordered steps to execute.
    pub steps: Vec<Step>,
    /// Live gate commands suggested for the owner to approve (not executed).
    pub suggest: Vec<String>,
}

/// Workspace-wide files that affect every crate's build.
pub const WORKSPACE_FILES: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "clippy.toml",
    "rustfmt.toml",
    "deny.toml",
    "rust-toolchain.toml",
    "rust-toolchain",
    crate::linker::CARGO_CONFIG,
    crate::linker::DIST_CONFIG,
];

/// Prefix for every Rust test command generated by [`rust_test_command`].
pub const RUST_TEST_PREFIX: &[&str] = &["tools/scripts/rust-test.sh"];
/// Cache path for smoke's ast-grep step.
pub const AST_GREP_CACHE: &str = "tools/bin/ast-grep-cache";
/// Directory into which smoke's Go compile step writes binaries.
pub const GO_COMPILE_DIR: &str = "bin/compile/";
/// Folder holding full-sweep per-file reports.
pub const SWEEP_REPORTS: &str = "target/sweep-reports";
/// Chain name for full-sweep steps.
pub const SWEEP_CHAIN: &str = "sweep";
/// Chain name for scorecard steps.
pub const SCORECARD_CHAIN: &str = "scorecard";
/// Chain name serialising `golangci-lint` invocations.
pub const GOLANGCI_LINT_CHAIN: &str = "golangci-lint";
/// Chain name serialising `bun install` before `bun test`/`tsc`.
pub const TYPESCRIPT_CHAIN: &str = "typescript";
/// Chain name serialising provider conformance build and tests.
pub const PROVIDER_CONFORM_CHAIN: &str = "provider-conform";
/// Scorecard output file path.
pub const SCORECARD_FILE: &str = "tools/bin/scorecard-local.jsonl";
/// Scorecard data directory prefix.
pub const SCORECARD_FILES: &str = "tools/testdata/scorecard/";
/// Open findings directory prefix.
pub const FINDINGS_FILES: &str = "docs/proposals/forge/core-platform/findings/";
/// Catalogue configuration file read by `swd --print-registry`.
pub const NAMES_CATALOGUE: &str = "clients/cli/pkg/skills/generate/catalogue.yaml";

/// Go packages that generate or hold capability-name constants.
pub const NAMES_PACKAGES: &[&str] = &[
    "github.com/fairly-certain/somewhere/clients/cli/pkg/skills/names",
    "github.com/fairly-certain/somewhere/clients/cli/pkg/capability",
];
/// Go roots for scripted evaluation scorecard measures.
pub const EVAL_ROOTS: &[&str] = &[
    "github.com/fairly-certain/somewhere/tools/cmd/sw-eval",
    "github.com/fairly-certain/somewhere/tools/cmd/sw-scorecard",
];
/// Go roots for descriptor-count scorecard measures.
pub const DESCRIPTOR_ROOTS: &[&str] = &[
    "github.com/fairly-certain/somewhere/clients/cli/pkg/skills/generate",
    "github.com/fairly-certain/somewhere/tools/internal/scorecard",
    "github.com/fairly-certain/somewhere/tools/cmd/sw-scorecard",
];

/// Data files outside any Go package mapped to the Go packages whose tests read them.
pub const DATA_READERS: &[(&str, &[&str])] = &[
    (
        SCORECARD_FILES,
        &[
            "github.com/fairly-certain/somewhere/tools/internal/scorecard",
            "github.com/fairly-certain/somewhere/tools/cmd/sw-scorecard",
            "github.com/fairly-certain/somewhere/tools/cmd/sw-dev-loop",
        ],
    ),
    (
        FINDINGS_FILES,
        &["github.com/fairly-certain/somewhere/tools/internal/scorecard"],
    ),
];

/// Make targets that never invoke Cargo or rustc.
const NON_RUST_MAKE_TARGETS: &[&str] = &[
    "doc-links",
    "go-boundary",
    "image-lint",
    "registers-lint",
    "spellcheck",
    "statecharts",
    "workflow-audit",
    "workflow-lint",
];

/// Builder for [`Plan`].
pub(crate) struct Planner {
    pub(crate) plan: Plan,
}

impl Planner {
    pub(crate) fn new(tier: Tier) -> Self {
        Self {
            plan: Plan {
                tier,
                said: Vec::new(),
                steps: Vec::new(),
                suggest: Vec::new(),
            },
        }
    }

    pub(crate) fn say(&mut self, msg: impl Into<String>) {
        self.plan.said.push(msg.into());
    }

    pub(crate) fn add(&mut self, mut step: Step) {
        if step.args.len() > RUST_TEST_PREFIX.len()
            && step
                .args
                .iter()
                .take(RUST_TEST_PREFIX.len())
                .map(String::as_str)
                .eq(RUST_TEST_PREFIX.iter().copied())
        {
            let profile = match self.plan.tier {
                Tier::Check | Tier::Smoke => Tier::Smoke,
                Tier::Targeted => Tier::Targeted,
            };
            step.env
                .push(format!("NEXTEST_PROFILE={}", profile.as_str()));
        }
        let duplicate = self.plan.steps.iter().any(|had| {
            had.dir == step.dir
                && had.chain == step.chain
                && had.env == step.env
                && had.args == step.args
        });
        if !duplicate {
            self.plan.steps.push(step);
        }
    }
}

/// Builds a `tools/scripts/rust-test.sh` command.
pub fn rust_test_command(crates: &[&str], flags: &[&str], test_args: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = RUST_TEST_PREFIX.iter().map(|s| (*s).to_owned()).collect();
    args.push("--locked".to_owned());
    args.extend(flags.iter().map(|s| (*s).to_owned()));
    args.extend(package_flags(crates));
    if !test_args.is_empty() {
        args.push("--".to_owned());
        args.extend(test_args.iter().map(|s| (*s).to_owned()));
    }
    args
}

/// Splits a target's test arguments at `--` into cargo flags and test binary args.
pub(crate) fn rust_test_args<'a>(args: &'a [&'a str]) -> (&'a [&'a str], &'a [&'a str]) {
    if let Some(i) = args.iter().position(|a| *a == "--") {
        (&args[..i], &args[i + 1..])
    } else {
        (args, &[])
    }
}

/// Expands crate names to `-p <crate>` pairs.
pub(crate) fn package_flags(crates: &[&str]) -> Vec<String> {
    let mut out = Vec::with_capacity(crates.len() * 2);
    for c in crates {
        out.push("-p".to_owned());
        out.push((*c).to_owned());
    }
    out
}

/// Builds `cargo clippy` arguments for either the whole workspace or specific crates.
pub(crate) fn clippy_args(goos: &str, crates: &[String]) -> Vec<String> {
    let mut args: Vec<String> = ["cargo", "clippy", "--locked", "--all-targets"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    if crates.is_empty() {
        args.push("--workspace".to_owned());
        if goos == "darwin" {
            args.push("--exclude".to_owned());
            args.push("sw-guestd".to_owned());
        }
    } else {
        let refs: Vec<&str> = crates.iter().map(String::as_str).collect();
        args.extend(package_flags(&refs));
    }
    args.push("--".to_owned());
    args.push("-D".to_owned());
    args.push("warnings".to_owned());
    args
}

/// Returns the Go module root directory containing `file`, or `None`.
pub(crate) fn go_module_dir(file: &str) -> Option<&'static str> {
    GO_MODULES
        .iter()
        .find(|m| file.starts_with(m.dir) && file.as_bytes().get(m.dir.len()) == Some(&b'/'))
        .map(|m| m.dir)
}

/// Reports whether `changed` touches any Go module.
pub fn needs_packages(changed: &[String]) -> bool {
    changed.iter().any(|f| go_module_dir(f).is_some())
}

/// Returns affected Go modules (including dependants) in deterministic order.
pub fn affected_go_modules(changed: &[String]) -> Vec<GoModule> {
    let mut hit = BTreeSet::new();
    for file in changed {
        if let Some(mod_dir) = go_module_dir(file) {
            for dep in go_module_dependants(mod_dir) {
                hit.insert(*dep);
            }
        }
    }
    filter_go_modules(&hit)
}

/// Returns Go modules directly containing at least one changed file.
pub fn direct_go_modules(changed: &[String]) -> Vec<GoModule> {
    let mut hit = BTreeSet::new();
    for file in changed {
        if let Some(mod_dir) = go_module_dir(file) {
            hit.insert(mod_dir);
        }
    }
    filter_go_modules(&hit)
}

pub(crate) fn filter_go_modules(hit: &BTreeSet<&str>) -> Vec<GoModule> {
    GO_MODULES
        .iter()
        .copied()
        .filter(|m| hit.contains(m.dir))
        .collect()
}

pub(crate) fn changed_go_module_dirs(go_all: &[String]) -> Vec<String> {
    let mut hit = BTreeSet::new();
    for m in GO_MODULES {
        let mod_file = format!("{}/go.mod", m.dir);
        let sum_file = format!("{}/go.sum", m.dir);
        if go_all.iter().any(|f| f == &mod_file || f == &sum_file) {
            hit.insert(m.dir);
            if m.dir == "clients/cli" {
                for other in GO_MODULES {
                    hit.insert(other.dir);
                }
            }
        }
    }
    GO_MODULES
        .iter()
        .filter(|m| hit.contains(m.dir))
        .map(|m| m.dir.to_owned())
        .collect()
}

/// Reads workspace member directories from `root/Cargo.toml` without running `cargo metadata`.
pub(crate) fn workspace_member_dirs(root: &Path) -> Option<Vec<String>> {
    if root.as_os_str().is_empty() {
        return None;
    }
    let text = std::fs::read_to_string(root.join("Cargo.toml")).ok()?;
    let value: toml::Value = toml::from_str(&text).ok()?;
    let members = value.get("workspace")?.get("members")?.as_array()?;
    let dirs: Vec<String> = members
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.trim_end_matches('/').to_owned()))
        .collect();
    if dirs.is_empty() { None } else { Some(dirs) }
}

/// Reports whether `cargo metadata` is required for `changed`.
pub fn needs_crates(root: &Path, changed: &[String]) -> bool {
    if changed.is_empty() {
        return false;
    }
    let Some(dirs) = workspace_member_dirs(root) else {
        return true;
    };
    changed.iter().any(|file| {
        WORKSPACE_FILES.contains(&file.as_str())
            || dirs.iter().any(|dir| {
                file == dir
                    || (file.starts_with(dir) && file.as_bytes().get(dir.len()) == Some(&b'/'))
            })
    })
}

/// Reports whether any step in `steps` invokes Cargo/Rust and needs linker/wrapper preflights.
pub fn plan_needs_rust_preflight(steps: &[Step]) -> bool {
    for step in steps {
        let Some(first) = step.args.first().map(String::as_str) else {
            continue;
        };
        match first {
            "cargo" | "tools/scripts/rust-test.sh" => return true,
            "make" => match step.args.get(1).map(String::as_str) {
                Some(t) if NON_RUST_MAKE_TARGETS.contains(&t) => {}
                _ => return true,
            },
            _ => {}
        }
    }
    false
}

/// Computes the relative path to `.golangci.yml` from `mod_dir`.
pub(crate) fn golangci_config(mod_dir: &str) -> String {
    let depth = mod_dir.matches('/').count() + 1;
    format!("{}.golangci.yml", "../".repeat(depth))
}

/// Go package paths grouped by owning module.
pub(crate) struct ModulePackages {
    pub(crate) module: GoModule,
    pub(crate) rels: Vec<String>,
}

pub(crate) fn group_by_module(paths: &[String]) -> Vec<ModulePackages> {
    let mut by_mod: Vec<Vec<String>> = vec![Vec::new(); GO_MODULES.len()];
    for p in paths {
        for (idx, m) in GO_MODULES.iter().enumerate() {
            if p == m.path {
                by_mod[idx].push(".".to_owned());
                break;
            }
            if let Some(rel) = p.strip_prefix(m.path).and_then(|r| r.strip_prefix('/')) {
                by_mod[idx].push(format!("./{rel}"));
                break;
            }
        }
    }
    GO_MODULES
        .iter()
        .copied()
        .zip(by_mod)
        .filter(|(_, rels)| !rels.is_empty())
        .map(|(module, rels)| ModulePackages { module, rels })
        .collect()
}

/// Converts a Go import path to a repository-relative path when inside one of `GO_MODULES`.
pub fn short_path(p: &str) -> String {
    for m in GO_MODULES {
        if p == m.path {
            return m.dir.to_owned();
        }
        if let Some(rel) = p.strip_prefix(m.path).and_then(|r| r.strip_prefix('/')) {
            return format!("{}/{rel}", m.dir);
        }
    }
    p.to_owned()
}

pub(crate) fn short_paths(paths: &[String]) -> Vec<String> {
    paths.iter().map(|p| short_path(p)).collect()
}

pub(crate) fn listed(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

pub(crate) fn sorted_keys(set: &BTreeSet<String>) -> Vec<String> {
    set.iter().cloned().collect()
}

pub(crate) fn union_strings(into: &mut Vec<String>, items: impl IntoIterator<Item = String>) {
    for item in items {
        if !into.contains(&item) {
            into.push(item);
        }
    }
}

pub(crate) fn without_str(items: &[&str], excluded: &str) -> Vec<String> {
    items
        .iter()
        .copied()
        .filter(|x| *x != excluded)
        .map(str::to_owned)
        .collect()
}

/// Numeric order for crash-sweep scenario names (`S2` before `S10`).
pub(crate) fn scenario_order(name: &str) -> u64 {
    name.strip_prefix('S')
        .and_then(|rest| rest.parse::<u64>().ok())
        .unwrap_or(1 << 20)
}
