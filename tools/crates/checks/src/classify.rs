//! Change classification and graph reachability helpers for planning.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use crate::gotimes::{GoTime, IMPORTER_BUDGET_SECONDS};
use crate::targets::{FIXTURES, MODELS_RULE, rule_for};
use crate::tier::{
    Crate, DATA_READERS, GO_MODULES, GoModule, Group, Inputs, PHASES, Package, Plan,
    RUST_DATA_READERS, WORKSPACE_FILES, filter_go_modules, go_module_dependants, go_module_dir,
    short_path,
};

pub(crate) const AST_GREP_TEST: &str = "tools/scripts/ast-grep_test.sh";
pub(crate) const RUNTIME_INSTALL_TEST: &str = "tools/scripts/runtime-d-install_test.sh";

#[derive(Debug, Default)]
pub(crate) struct Change {
    pub(crate) crates: BTreeSet<String>,
    pub(crate) crate_files: BTreeMap<String, Vec<String>>,
    pub(crate) workspace: Vec<String>,
    pub(crate) packages: BTreeSet<String>,
    pub(crate) go_all: Vec<String>,
    pub(crate) shell: Vec<String>,
    pub(crate) docs: Vec<String>,
    pub(crate) scenarios: Vec<String>,
    pub(crate) rules: BTreeMap<String, Vec<String>>,
    pub(crate) unplaced: Vec<String>,
    pub(crate) read: Vec<String>,
    pub(crate) readers: BTreeSet<String>,
    pub(crate) rust_read: Vec<String>,
    pub(crate) rust_readers: BTreeSet<String>,
}

impl Change {
    fn readers_of(&mut self, file: &str) {
        let mut matched_go = false;
        for (prefix, pkgs) in DATA_READERS {
            if file.starts_with(prefix) {
                for pkg in *pkgs {
                    self.readers.insert((*pkg).to_owned());
                }
                matched_go = true;
            }
        }
        if matched_go {
            self.read.push(file.to_owned());
        }
        let mut matched_rust = false;
        for (prefix, crates) in RUST_DATA_READERS {
            if file.starts_with(prefix) {
                for cr in *crates {
                    self.rust_readers.insert((*cr).to_owned());
                }
                matched_rust = true;
            }
        }
        if matched_rust {
            self.rust_read.push(file.to_owned());
        }
    }
}

pub(crate) fn classify(in_data: &Inputs<'_>) -> Change {
    let mut c = Change::default();
    let mut crates = in_data.crates.clone();
    crates.sort_by_key(|a| std::cmp::Reverse(a.dir.len()));
    let packages: BTreeMap<&str, &str> = in_data
        .packages
        .iter()
        .map(|p| (p.dir.as_str(), p.path.as_str()))
        .collect();

    for file in &in_data.changed {
        if file.ends_with(".sh") {
            c.shell.push(file.clone());
        }
        c.readers_of(file);
        if WORKSPACE_FILES.contains(&file.as_str()) {
            c.workspace.push(file.clone());
            continue;
        }
        if file.ends_with(".md") {
            c.docs.push(file.clone());
            continue;
        }
        if let Some(scenario) = scenario_file(file) {
            c.scenarios.push(scenario);
            continue;
        }
        let crate_name = crate_of(&crates, file);
        if !crate_name.is_empty() {
            c.crates.insert(crate_name.to_owned());
            c.crate_files
                .entry(crate_name.to_owned())
                .or_default()
                .push(file.clone());
            continue;
        }
        if go_module_dir(file).is_some() {
            let ruled = rule_for(file);
            if let Some(r) = ruled {
                c.rules
                    .entry(r.name.to_owned())
                    .or_default()
                    .push(file.clone());
            }
            let dir = parent_dir(file);
            if let Some(pkg) = package_of(&packages, dir) {
                c.packages.insert(pkg.to_owned());
            } else if ruled.is_none() {
                c.go_all.push(file.clone());
            }
            continue;
        }
        if let Some(r) = rule_for(file) {
            c.rules
                .entry(r.name.to_owned())
                .or_default()
                .push(file.clone());
            continue;
        }
        c.unplaced.push(file.clone());
    }
    c
}

fn parent_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) => "/",
        Some(idx) => &path[..idx],
        None => ".",
    }
}

pub(crate) fn scenario_file(file: &str) -> Option<String> {
    let rest = file.strip_prefix(FIXTURES)?.strip_prefix('/')?;
    if rest.contains('/') {
        return None;
    }
    let stem = rest.strip_prefix("scenario-")?.strip_suffix(".yaml")?;
    if !stem.starts_with('s') {
        return None;
    }
    Some(stem.to_ascii_uppercase())
}

pub(crate) fn crate_of<'a>(crates: &'a [Crate], file: &str) -> &'a str {
    for c in crates {
        if file.starts_with(&c.dir) && file.as_bytes().get(c.dir.len()) == Some(&b'/') {
            return &c.name;
        }
    }
    ""
}

fn package_of<'a>(packages: &BTreeMap<&str, &'a str>, dir: &str) -> Option<&'a str> {
    let mut d = dir;
    while !d.is_empty() && d != "." && d != "/" {
        if let Some(p) = packages.get(d) {
            return Some(*p);
        }
        d = parent_dir(d);
    }
    None
}

pub(crate) fn has_any_rule(c: &Change, names: &[&str]) -> bool {
    names
        .iter()
        .any(|n| c.rules.get(*n).is_some_and(|v| !v.is_empty()))
}

pub(crate) fn rust_check_needed(c: &Change) -> bool {
    !c.crates.is_empty()
        || !c.rust_read.is_empty()
        || !c.workspace.is_empty()
        || !c.scenarios.is_empty()
        || !c.unplaced.is_empty()
        || has_any_rule(
            c,
            &[
                "the app contract",
                "the kernel's fixtures",
                "the Rust test runner's configuration",
                MODELS_RULE,
                "the boundary policy",
                "the planted proofs of the Rust bans",
            ],
        )
}

pub(crate) fn go_build_needed(c: &Change) -> bool {
    !c.packages.is_empty()
        || !c.go_all.is_empty()
        || !c.read.is_empty()
        || !c.unplaced.is_empty()
        || has_any_rule(
            c,
            &[
                "the app contract",
                "the kernel's fixtures",
                "the gates",
                "the gates' kill driver",
                "the evaluation's harness tests",
                "the generated capability names",
            ],
        )
}

pub(crate) fn affected_go_build_modules(c: &Change) -> Vec<GoModule> {
    if !c.unplaced.is_empty()
        || has_any_rule(
            c,
            &[
                "the app contract",
                "the kernel's fixtures",
                "the generated capability names",
            ],
        )
    {
        return GO_MODULES.to_vec();
    }
    let mut hit = BTreeSet::new();
    let mark = |hit: &mut BTreeSet<&str>, mod_dir: &str| {
        for dep in go_module_dependants(mod_dir) {
            hit.insert(*dep);
        }
    };
    let mark_pkg = |hit: &mut BTreeSet<&str>, pkg: &str| {
        for m in GO_MODULES {
            if pkg == m.path
                || (pkg.starts_with(m.path) && pkg.as_bytes().get(m.path.len()) == Some(&b'/'))
            {
                mark(hit, m.dir);
                return;
            }
        }
    };
    for pkg in &c.packages {
        mark_pkg(&mut hit, pkg);
    }
    for f in &c.go_all {
        if let Some(mod_dir) = go_module_dir(f) {
            mark(&mut hit, mod_dir);
        }
    }
    for pkg in &c.readers {
        mark_pkg(&mut hit, pkg);
    }
    if has_any_rule(
        c,
        &[
            "the gates",
            "the gates' kill driver",
            "the evaluation's harness tests",
        ],
    ) {
        mark(&mut hit, "tools");
    }
    let mods = filter_go_modules(&hit);
    if mods.is_empty() {
        GO_MODULES.to_vec()
    } else {
        mods
    }
}

pub(crate) fn has_rust_rule12_file(changed: &[String]) -> bool {
    changed.iter().any(|f| {
        f.ends_with(".rs")
            && (f.starts_with("core/") || f.starts_with("daemon/") || f.starts_with("families/"))
    })
}

pub(crate) fn ast_grep_input(p: &str) -> bool {
    p == "tools/scripts/ast-grep.sh"
        || p == AST_GREP_TEST
        || p == "sgconfig.yml"
        || p.starts_with("lint/ast-grep")
}

pub(crate) fn runtime_install_input(p: &str) -> bool {
    p == "tools/scripts/runtime-d-install.sh" || p == RUNTIME_INSTALL_TEST
}

pub(crate) fn paired_shell_tests(in_data: &Inputs<'_>) -> Vec<String> {
    let Some(exists) = in_data.exists else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    for p in &in_data.changed {
        if !p.starts_with("tools/scripts/") || !p.ends_with(".sh") {
            continue;
        }
        let test_path = if p.ends_with("_test.sh") {
            p.clone()
        } else {
            format!("{}_test.sh", p.trim_end_matches(".sh"))
        };
        if test_path == AST_GREP_TEST || test_path == RUNTIME_INSTALL_TEST {
            continue;
        }
        if exists(&test_path) {
            seen.insert(test_path);
        }
    }
    seen.into_iter().collect()
}

pub(crate) fn existing(in_data: &Inputs<'_>, files: &[String]) -> Vec<String> {
    files
        .iter()
        .filter(|f| in_data.exists.is_none_or(|exists| exists(f)))
        .cloned()
        .collect()
}

pub(crate) fn within_budget(
    importers: &[String],
    times: &BTreeMap<String, GoTime>,
) -> (Vec<String>, Vec<String>) {
    let mut kept = Vec::new();
    let mut slow = Vec::new();
    for p in importers {
        let short = short_path(p);
        if let Some(t) = times.get(&short)
            && t.seconds > IMPORTER_BUDGET_SECONDS
        {
            slow.push(format!("{short} ({:.0} s)", t.seconds));
            continue;
        }
        kept.push(p.clone());
    }
    (kept, slow)
}

pub(crate) fn reverse_dependants_of(crates: &[Crate], changed: &BTreeSet<String>) -> Vec<String> {
    let mut rev: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for c in crates {
        for d in &c.deps {
            if d != &c.name {
                rev.entry(d.as_str()).or_default().push(c.name.as_str());
            }
        }
    }
    let mut seen: BTreeSet<&str> = changed.iter().map(String::as_str).collect();
    let mut queue: VecDeque<&str> = changed.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    while let Some(cur) = queue.pop_front() {
        if let Some(nexts) = rev.get(cur) {
            for next in nexts {
                if seen.insert(*next) {
                    out.push((*next).to_owned());
                    queue.push_back(*next);
                }
            }
        }
    }
    out.sort();
    out
}

pub(crate) fn transitive_importers_of(
    packages: &[Package],
    changed: &BTreeSet<String>,
) -> Vec<String> {
    let mut rev: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for p in packages {
        for imp in &p.imports {
            if imp != &p.path {
                rev.entry(imp.as_str()).or_default().push(p.path.as_str());
            }
        }
    }
    let mut seen: BTreeSet<&str> = changed.iter().map(String::as_str).collect();
    let mut queue: VecDeque<&str> = changed.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    while let Some(cur) = queue.pop_front() {
        if let Some(nexts) = rev.get(cur) {
            for next in nexts {
                if seen.insert(*next) {
                    out.push((*next).to_owned());
                    queue.push_back(*next);
                }
            }
        }
    }
    out.sort();
    out
}

pub(crate) fn dependants_of(crates: &[Crate], changed: &BTreeSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    for c in crates {
        if changed.contains(&c.name) {
            continue;
        }
        let hit = c
            .deps
            .iter()
            .chain(c.dev_deps.iter())
            .any(|d| changed.contains(d) && d != &c.name);
        if hit {
            out.push(c.name.clone());
        }
    }
    out.sort();
    out
}

pub(crate) fn daemon_closure(crates: &[Crate]) -> BTreeSet<String> {
    crate::ci::closure_of(crates, &["swd", "sw-provider-docker", "sw-broker"])
}

pub(crate) fn importers_of(packages: &[Package], changed: &BTreeSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    for p in packages {
        if changed.contains(&p.path) {
            continue;
        }
        if p.imports.iter().any(|i| changed.contains(i)) {
            out.push(p.path.clone());
        }
    }
    out.sort();
    out
}

pub(crate) fn sort_steps(plan: &mut Plan) {
    let group_rank = |g: Group| -> usize {
        for (pi, phase) in PHASES.iter().enumerate() {
            if let Some(gi) = phase.iter().position(|x| *x == g) {
                return pi * 2 + gi;
            }
        }
        usize::MAX
    };
    plan.steps.sort_by_key(|s| group_rank(s.group));
}

pub(crate) fn phase_line(steps: &[crate::tier::Step]) -> String {
    let mut parts = Vec::new();
    for phase in PHASES {
        let mut groups = Vec::new();
        for g in *phase {
            let count = steps.iter().filter(|s| s.group == *g).count();
            if count > 0 {
                groups.push(format!("{g} ({count})"));
            }
        }
        match groups.len() {
            0 => {}
            1 => parts.push(groups.remove(0)),
            _ => parts.push(format!("{} at once", groups.join(" and "))),
        }
    }
    format!(
        "{}; a critical step's failure stops the rest, any other failure is collected",
        parts.join(", then ")
    )
}

/// Helper used by callers needing normalized slash path from a `Path`.
pub(crate) fn _slash_path(p: &Path) -> String {
    p.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}
