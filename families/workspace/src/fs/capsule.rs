//! `workspace.capsule.v1`: a compact orientation of a checkout in one repeatable read, so an
//! agent learns what the checkout is and how to build, test, lint and format it before it
//! reads any source. One listing and one batched read over the machine's workspace calls:
//! the ecosystems its manifests name, the package's name, its scripts and Makefile targets,
//! the commands they suggest, the hints a project leaves in `.somewhere/agent-hints.md` or
//! `.somewhere/agent-hints.yaml`, and its top-level entries. Nothing here names a project: every
//! command comes from the checkout's own manifests and lockfiles.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use sw_compute::workspace_fs::{ListRequest, ReadItem, ReadRequest};
use sw_compute::{OperationContext, RunDir};
use sw_kernel_types::EffectCall;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use super::args::CapsuleArguments;
use super::out::{CapsuleCommand, CapsuleOut};
use super::prefetch::{Find, Speculate, Wanted};
use super::read::{RUNNING, SCOPE};
use super::{READ_TIMEOUT, running};
use crate::Instances;
use crate::failure::WorkspaceFailure;

mod monorepo;

/// How deep the listing walks by default, and at most.
const DEPTH: u64 = 2;
const DEPTH_CAP: u64 = 3;
/// The most entries the listing answers.
const MAX_ENTRIES: u64 = 400;
/// Names the listing never enters: dependencies, build output and caches.
pub(super) const SKIP: [&str; 12] = [
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".turbo",
    "coverage",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
];
/// The hint files a project may leave, in the order they are preferred.
const HINT_FILES: [&str; 3] = [
    ".somewhere/agent-hints.md",
    ".somewhere/agent-hints.yaml",
    ".somewhere/agent-hints.yml",
];
/// The bytes of hints answered.
const HINT_BYTES: usize = 2 << 10;
/// The manifests read, each with the bytes read of it.
const MANIFESTS: [(&str, u64); 5] = [
    ("package.json", 32 << 10),
    ("Cargo.toml", 8 << 10),
    ("go.mod", 4 << 10),
    ("pyproject.toml", 8 << 10),
    ("Makefile", 8 << 10),
];
/// The most scripts, commands and top-level entries answered.
const MAX_SCRIPTS: usize = 30;
const MAX_COMMANDS: usize = 14;
const MAX_TOP: usize = 40;
/// The longest script body answered.
const SCRIPT_CHARS: usize = 120;

/// `workspace.capsule.v1`.
pub(crate) struct Capsule {
    pub(crate) instances: Instances,
}

impl Verb for Capsule {
    const NAME: &'static str = "workspace.capsule.v1";
    type Input = CapsuleArguments;
    type Output = CapsuleOut;
    type Class = RepeatableRead;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Orient in a running machine's checkout in one compact call: its ecosystems, package name, scripts and Makefile targets, the build, test, lint and format commands its manifests suggest, the project's .somewhere/agent-hints, and its top-level entries.",
            "Starting work in an unfamiliar checkout, before reading source or choosing the commands to give workspace.run.v1 or a patch's verify.",
        )
        .avoid_when("Reading or searching source, which is workspace.read.v1, workspace.search.v1 or workspace.outline.v1.")
        .prerequisite(RUNNING, None)
        .example(json!({"machine": "firecracker/int-9313", "repository": "frontends/frontend"}))
        .arguments(
            &[
                &SCOPE[..],
                &[(
                    "max_depth",
                    "How deep to look for manifests and hints: 2 by default, 3 at most.",
                )],
            ]
            .concat(),
        )
    }

    async fn run(
        &self,
        arguments: CapsuleArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<CapsuleOut>, WorkspaceFailure> {
        capsule(
            &self.instances,
            &OperationContext::of(&call, None),
            arguments,
        )
        .await
    }
}

/// Serves one capsule.
pub(crate) async fn capsule(
    instances: &Instances,
    op: &OperationContext,
    arguments: CapsuleArguments,
) -> Result<Ran<CapsuleOut>, WorkspaceFailure> {
    let scope = arguments.scope();
    let root = scope.dir()?;
    let reached = instances.fs(&scope)?;
    let depth = arguments.max_depth.unwrap_or(DEPTH).clamp(1, DEPTH_CAP);
    let listing = ListRequest {
        machine: reached.name.clone(),
        root: root.clone(),
        path: String::new(),
        depth: Some(depth),
        max_entries: Some(MAX_ENTRIES),
        include_hidden: Some(true),
        skip: Some(SKIP.iter().map(|s| (*s).to_owned()).collect()),
        timeout: READ_TIMEOUT,
    };
    let speculate = speculation(&root, depth);
    let fs = reached
        .prefetched(op, &[Wanted::List(listing.clone())], Some(&speculate))
        .await?;
    let listed = running(&reached.machine, fs.list(op, listing).await?)?;
    let paths: BTreeSet<String> = listed
        .entries
        .iter()
        .map(|e| e.path.trim_start_matches("./").to_owned())
        .collect();
    let top = top_entries(&listed.entries);
    let present = |name: &str| paths.contains(name);

    let hint_file = HINT_FILES.iter().copied().find(|h| present(h));
    let sub_manifests = monorepo::discover_sub_manifests(&paths);
    let mut items: Vec<ReadItem> = MANIFESTS
        .iter()
        .filter(|(name, _)| present(name))
        .map(|(name, bytes)| item(name, *bytes))
        .collect();
    if let Some(hints) = hint_file {
        items.push(item(hints, HINT_BYTES as u64));
    }
    items.extend(monorepo::read_items(&sub_manifests));
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    if !items.is_empty() {
        let request = ReadRequest {
            machine: reached.name.clone(),
            root,
            items,
            max_total_bytes: Some(96 << 10),
            include_line_numbers: false,
            timeout: READ_TIMEOUT,
        };
        let reply = running(&reached.machine, fs.read(op, request).await?)?;
        for read in reply.items {
            if read.exists && read.error.is_none() {
                texts.insert(read.path, read.content);
            }
        }
    }

    let mut found = Found::default();
    if let Some(text) = texts.get("package.json") {
        found.node(text, &present);
    } else if present("package.json") {
        found.ecosystem("node");
    }
    if present("Cargo.toml") {
        found.rust(texts.get("Cargo.toml").map(String::as_str));
    }
    if present("go.mod") {
        found.go(texts.get("go.mod").map(String::as_str), &present);
    }
    if [
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "requirements.txt",
    ]
    .iter()
    .any(|m| present(m))
    {
        found.python(texts.get("pyproject.toml").map(String::as_str), &present);
    }
    if ["pom.xml", "build.gradle", "build.gradle.kts"]
        .iter()
        .any(|m| present(m))
    {
        found.jvm(&present);
    }
    if let Some(text) = texts.get("Makefile") {
        found.make(text);
    }
    monorepo::analyze(&mut found, &sub_manifests, &texts, &present);
    let hints = hint_file
        .and_then(|h| texts.get(h))
        .map(|text| hint_lines(text))
        .unwrap_or_default();
    found.commands.truncate(MAX_COMMANDS);

    let summary = format!(
        "Oriented in {} on {}: {}; {} scripts, {} suggested commands{}.",
        scope.label(),
        reached.machine,
        if found.ecosystems.is_empty() {
            "no known ecosystem".to_owned()
        } else {
            found.ecosystems.join(", ")
        },
        found.scripts.len(),
        found.commands.len(),
        if hints.is_empty() { "" } else { " and hints" }
    );
    let native = json!({"ecosystems": found.ecosystems.len(), "commands": found.commands.len()});
    let output = CapsuleOut {
        machine: reached.machine,
        root: scope.label(),
        ecosystems: found.ecosystems,
        package_name: found.package_name,
        scripts: found.scripts,
        recommended_commands: found.commands,
        hints,
        top_entries: top,
        sub_manifests,
    };
    Ok(Ran::new(output, native, summary))
}

/// The sub-package manifests [`monorepo::read_items`] reads.
const SUB_MANIFEST_READS: [&str; 4] = ["package.json", "Cargo.toml", "go.mod", "pyproject.toml"];
/// The most of them it reads.
const MAX_SUB_MANIFEST_READS: usize = 8;

/// The files the guest picks to load after the listing, as the capsule picks them from it: the
/// root's manifests and hint files, then the sub-package manifests it reads, those two levels
/// deep before those three deep, outside hidden and skipped directories.
fn speculation(root: &RunDir, depth: u64) -> Speculate {
    let exact = MANIFESTS
        .iter()
        .map(|(name, _)| *name)
        .chain(HINT_FILES)
        .map(str::to_owned)
        .collect();
    let prune: Vec<String> = std::iter::once(".*")
        .chain(SKIP)
        .map(str::to_owned)
        .collect();
    let finds = (2..=depth)
        .map(|level| Find {
            dir: String::new(),
            max_depth: level,
            only_deepest: true,
            prune: prune.clone(),
            names: SUB_MANIFEST_READS.iter().map(|n| (*n).to_owned()).collect(),
            fold_case: false,
            exclude: Vec::new(),
        })
        .collect();
    Speculate {
        root: root.clone(),
        exact,
        finds,
        max_files: MAX_SUB_MANIFEST_READS,
    }
}

fn item(path: &str, max_bytes: u64) -> ReadItem {
    ReadItem {
        path: path.to_owned(),
        start_line: None,
        end_line: None,
        byte_offset: None,
        max_bytes: Some(max_bytes),
    }
}

/// The scope's own entries, a directory with a trailing `/`, directories first.
fn top_entries(entries: &[sw_compute::workspace_fs::FsMeta]) -> Vec<String> {
    let mut dirs = BTreeSet::new();
    let mut files = BTreeSet::new();
    for entry in entries {
        let path = entry.path.trim_start_matches("./");
        match path.split_once('/') {
            Some((first, _)) if !first.is_empty() => {
                dirs.insert(format!("{first}/"));
            }
            Some(_) => {}
            None if entry.kind.as_deref() == Some("directory") => {
                dirs.insert(format!("{path}/"));
            }
            None if !path.is_empty() => {
                files.insert(path.to_owned());
            }
            None => {}
        }
    }
    dirs.into_iter().chain(files).take(MAX_TOP).collect()
}

/// The hint file's non-empty lines, list markers trimmed, within [`HINT_BYTES`].
fn hint_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut used = 0;
    for line in text.lines() {
        let line = line.trim();
        let line = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .unwrap_or(line)
            .trim();
        if line.is_empty() || line == "---" {
            continue;
        }
        if used + line.len() > HINT_BYTES {
            break;
        }
        used += line.len();
        out.push(line.to_owned());
    }
    out
}

fn clipped(text: &str) -> String {
    let text = text.trim();
    match text.char_indices().nth(SCRIPT_CHARS) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_owned(),
    }
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_owned()).collect()
}

/// What the manifests say, gathered.
#[derive(Default)]
struct Found {
    ecosystems: Vec<String>,
    package_name: Option<String>,
    scripts: BTreeMap<String, String>,
    commands: Vec<CapsuleCommand>,
}

impl Found {
    fn ecosystem(&mut self, name: &str) {
        if !self.ecosystems.iter().any(|e| e == name) {
            self.ecosystems.push(name.to_owned());
        }
    }

    fn has(&self, kind: &str) -> bool {
        self.commands.iter().any(|c| c.kind == kind)
    }

    fn command(&mut self, kind: &str, command: Vec<String>, note: &str) {
        if !self.has(kind) {
            self.commands.push(CapsuleCommand {
                kind: kind.to_owned(),
                command,
                note: note.to_owned(),
            });
        }
    }

    fn script(&mut self, name: String, body: String) {
        if self.scripts.len() < MAX_SCRIPTS {
            self.scripts.insert(name, body);
        }
    }

    fn name(&mut self, name: Option<String>) {
        if self.package_name.is_none() {
            self.package_name = name.filter(|n| !n.is_empty());
        }
    }

    fn node(&mut self, text: &str, present: &dyn Fn(&str) -> bool) {
        self.ecosystem("node");
        let manifest: Value = serde_json::from_str(text).unwrap_or(Value::Null);
        self.name(manifest["name"].as_str().map(str::to_owned));
        let declared = manifest["packageManager"]
            .as_str()
            .and_then(|pm| pm.split('@').next())
            .filter(|pm| ["pnpm", "yarn", "bun", "npm"].contains(pm));
        let (pm, lock) = match declared {
            Some(pm) => (pm, "packageManager in package.json"),
            None if present("pnpm-lock.yaml") => ("pnpm", "pnpm-lock.yaml"),
            None if present("yarn.lock") => ("yarn", "yarn.lock"),
            None if present("bun.lock") || present("bun.lockb") => ("bun", "bun lockfile"),
            None if present("package-lock.json") => ("npm", "package-lock.json"),
            None => ("npm", "package.json"),
        };
        self.command("install", argv(&[pm, "install"]), lock);
        let scripts = manifest["scripts"].as_object().cloned().unwrap_or_default();
        for (name, body) in &scripts {
            if let Some(body) = body.as_str() {
                self.script(name.clone(), clipped(body));
            }
        }
        let kinds: [(&str, &[&str]); 7] = [
            (
                "typecheck",
                &["typecheck", "type-check", "check-types", "tsc"],
            ),
            ("lint", &["lint"]),
            ("test", &["test", "test:unit"]),
            ("format", &["format", "fmt"]),
            ("check", &["check"]),
            ("build", &["build"]),
            ("dev", &["dev", "start"]),
        ];
        for (kind, names) in kinds {
            if let Some(name) = names.iter().find(|n| scripts.contains_key(**n)) {
                self.command(
                    kind,
                    argv(&[pm, "run", name]),
                    &format!("script {name} in package.json"),
                );
            }
        }
        let depends = |dep: &str| {
            ["dependencies", "devDependencies"]
                .iter()
                .any(|k| manifest[k].get(dep).is_some())
        };
        if depends("vite-plus") {
            for (kind, sub) in [("test", "test"), ("lint", "lint"), ("format", "fmt")] {
                self.command(kind, argv(&["vp", sub]), "vite-plus in package.json");
            }
        }
        if depends("vitest") {
            self.command(
                "test",
                argv(&[pm, "exec", "vitest", "run"]),
                "vitest in package.json",
            );
        }
        if depends("typescript") {
            self.command(
                "typecheck",
                argv(&[pm, "exec", "tsc", "--noEmit"]),
                "typescript in package.json",
            );
        }
    }

    fn rust(&mut self, text: Option<&str>) {
        self.ecosystem("rust");
        if let Some(text) = text {
            self.name(toml_name(text, "[package]"));
        }
        let note = "Cargo.toml";
        self.command("build", argv(&["cargo", "build"]), note);
        self.command("test", argv(&["cargo", "test"]), note);
        self.command(
            "lint",
            argv(&["cargo", "clippy", "--all-targets", "--", "-D", "warnings"]),
            note,
        );
        self.command("format", argv(&["cargo", "fmt"]), note);
    }

    fn go(&mut self, text: Option<&str>, present: &dyn Fn(&str) -> bool) {
        self.ecosystem("go");
        if let Some(text) = text {
            self.name(
                text.lines()
                    .find_map(|l| l.trim().strip_prefix("module "))
                    .map(|m| m.trim().to_owned()),
            );
        }
        let note = "go.mod";
        self.command("build", argv(&["go", "build", "./..."]), note);
        self.command("test", argv(&["go", "test", "./..."]), note);
        if present(".golangci.yml") || present(".golangci.yaml") {
            self.command("lint", argv(&["golangci-lint", "run"]), ".golangci config");
        }
        self.command("lint", argv(&["go", "vet", "./..."]), note);
        self.command("format", argv(&["gofmt", "-l", "."]), note);
    }

    fn python(&mut self, text: Option<&str>, present: &dyn Fn(&str) -> bool) {
        self.ecosystem("python");
        if let Some(text) = text {
            self.name(toml_name(text, "[project]").or_else(|| toml_name(text, "[tool.poetry]")));
        }
        let (runner, note): (&[&str], &str) = if present("uv.lock") {
            (&["uv", "run"], "uv.lock")
        } else if present("poetry.lock") {
            (&["poetry", "run"], "poetry.lock")
        } else {
            (&[], "Python manifest")
        };
        let with = |words: &[&str]| -> Vec<String> { argv(&[runner, words].concat()) };
        if runner.first() == Some(&"uv") {
            self.command("install", argv(&["uv", "sync"]), note);
        }
        let mentions = |word: &str| text.is_some_and(|t| t.contains(word));
        if mentions("pytest") || present("pytest.ini") || present("conftest.py") || present("tests")
        {
            self.command("test", with(&["pytest"]), note);
        }
        if mentions("ruff") || present("ruff.toml") || present(".ruff.toml") {
            self.command("lint", with(&["ruff", "check"]), note);
            self.command("format", with(&["ruff", "format"]), note);
        }
        if mentions("mypy") {
            self.command("typecheck", with(&["mypy", "."]), note);
        }
    }

    fn jvm(&mut self, present: &dyn Fn(&str) -> bool) {
        self.ecosystem("jvm");
        if present("pom.xml") {
            let mvn = if present("mvnw") { "./mvnw" } else { "mvn" };
            self.command(
                "build",
                argv(&[mvn, "-q", "package", "-DskipTests"]),
                "pom.xml",
            );
            self.command("test", argv(&[mvn, "-q", "test"]), "pom.xml");
        } else {
            let gradle = if present("gradlew") {
                "./gradlew"
            } else {
                "gradle"
            };
            self.command(
                "build",
                argv(&[gradle, "build", "-x", "test"]),
                "build.gradle",
            );
            self.command("test", argv(&[gradle, "test"]), "build.gradle");
        }
    }

    fn make(&mut self, text: &str) {
        let mut lines = text.lines().peekable();
        let mut targets = Vec::new();
        while let Some(line) = lines.next() {
            if line.starts_with(['\t', ' ', '#', '.']) {
                continue;
            }
            let Some((name, rest)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            if rest.starts_with('=')
                || name.is_empty()
                || name.contains(['$', '%', ' ', '='])
                || targets.iter().any(|t: &String| t == name)
            {
                continue;
            }
            let recipe = lines
                .peek()
                .and_then(|next| next.strip_prefix('\t'))
                .map(clipped)
                .unwrap_or_default();
            targets.push(name.to_owned());
            self.script(format!("make {name}"), recipe);
        }
        for (kind, names) in [
            ("build", &["build", "all"][..]),
            ("test", &["test", "check"][..]),
            ("lint", &["lint"][..]),
            ("format", &["fmt", "format"][..]),
        ] {
            if let Some(name) = names.iter().find(|n| targets.iter().any(|t| t == *n)) {
                self.command(kind, argv(&["make", name]), "Makefile");
            }
        }
    }
}

/// `name = "…"` in a TOML manifest's `section`, read line by line.
fn toml_name(text: &str, section: &str) -> Option<String> {
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == section;
            continue;
        }
        if inside
            && let Some(rest) = line.strip_prefix("name")
            && let Some(value) = rest.trim_start().strip_prefix('=')
        {
            return Some(value.trim().trim_matches(['"', '\'']).to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_manifest_names_its_scripts_and_commands() {
        let mut found = Found::default();
        let present = |p: &str| p == "pnpm-lock.yaml";
        found.node(
            r#"{"name": "web", "scripts": {"test": "vitest run", "lint": "oxlint ."},
                "devDependencies": {"vitest": "1", "typescript": "5"}}"#,
            &present,
        );
        assert_eq!(found.package_name.as_deref(), Some("web"));
        assert_eq!(found.ecosystems, vec!["node"]);
        let commands: Vec<(&str, Vec<String>)> = found
            .commands
            .iter()
            .map(|c| (c.kind.as_str(), c.command.clone()))
            .collect();
        assert!(commands.contains(&("install", argv(&["pnpm", "install"]))));
        assert!(commands.contains(&("test", argv(&["pnpm", "run", "test"]))));
        assert!(commands.contains(&("lint", argv(&["pnpm", "run", "lint"]))));
        assert!(commands.contains(&("typecheck", argv(&["pnpm", "exec", "tsc", "--noEmit"]))));
    }

    #[test]
    fn manifests_of_other_ecosystems_are_read_without_a_parser() {
        assert_eq!(
            toml_name(
                "[workspace]\nname = \"no\"\n[package]\nname = \"forge\"\n",
                "[package]"
            ),
            Some("forge".into())
        );
        let mut found = Found::default();
        found.make("build:\n\tcargo build\n.PHONY: test\ntest: build\n\tcargo test\nX := 1\n");
        assert_eq!(
            found.scripts.get("make test").map(String::as_str),
            Some("cargo test")
        );
        assert!(!found.scripts.contains_key("make X"));
        assert!(found.has("build") && found.has("test"));
        assert_eq!(
            hint_lines("# Hints\n\n- use vp fmt\n* run make check\n"),
            vec!["# Hints", "use vp fmt", "run make check"]
        );
    }

    #[test]
    fn the_guest_picks_the_sub_manifests_the_capsule_reads() {
        let home = tempfile::tempdir().unwrap();
        let names = [
            "package.json",
            "web/package.json",
            "web/Cargo.toml",
            "a/go.mod",
            "b/pyproject.toml",
            "c/setup.py",
            "d/pom.xml",
            "apps/admin/package.json",
            "apps/zed/go.mod",
            "crates/core/Cargo.toml",
            "x/y/z/package.json",
            ".hidden/package.json",
            "apps/.cache/package.json",
            "node_modules/n/package.json",
            "vendor/package.json",
            "e/PACKAGE.JSON",
        ];
        for name in names {
            let path = home.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "{}").unwrap();
        }
        for depth in 1..=DEPTH_CAP {
            // What the capsule reads from a listing this deep, outside the skipped names.
            let paths: BTreeSet<String> = names
                .iter()
                .filter(|n| n.split('/').count() as u64 <= depth)
                .filter(|n| !n.split('/').any(|part| SKIP.contains(&part)))
                .map(|n| (*n).to_owned())
                .collect();
            let reads: Vec<String> =
                monorepo::read_items(&monorepo::discover_sub_manifests(&paths))
                    .into_iter()
                    .map(|i| i.path)
                    .collect();
            let speculate = speculation(&RunDir::Home, depth);
            let mut picked = Vec::new();
            for find in &speculate.finds {
                picked.extend(super::super::outline::tests::found(
                    home.path(),
                    &find.argv(),
                ));
            }
            picked.truncate(speculate.max_files);
            assert_eq!(picked, reads, "depth {depth}");
            assert_eq!(speculate.exact.len(), MANIFESTS.len() + HINT_FILES.len());
        }
    }

    #[test]
    fn monorepo_sub_manifests_are_discovered_at_depth_2_and_3() {
        let paths: BTreeSet<String> = [
            "README.md",
            "Makefile",
            "pnpm-lock.yaml",
            "web/package.json",
            "apps/admin/package.json",
            "packages/ui/package.json",
            "services/billing/Cargo.toml",
            "crates/core/Cargo.toml",
            "clients/cli/go.mod",
            ".hidden/package.json",
            "a/b/c/package.json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let subs = monorepo::discover_sub_manifests(&paths);
        assert_eq!(
            subs,
            vec![
                "web/package.json",
                "apps/admin/package.json",
                "clients/cli/go.mod",
                "crates/core/Cargo.toml",
                "packages/ui/package.json",
                "services/billing/Cargo.toml",
            ]
        );

        let mut texts = BTreeMap::new();
        texts.insert(
            "apps/admin/package.json".into(),
            r#"{"name": "admin", "scripts": {"typecheck": "tsc --noEmit", "test": "vitest run"}}"#
                .into(),
        );
        let mut found = Found::default();
        let present = |p: &str| paths.contains(p);
        monorepo::analyze(&mut found, &subs, &texts, &present);
        assert_eq!(found.ecosystems, vec!["node", "go", "rust"]);
        assert_eq!(
            found.scripts.get("apps/admin:test").map(String::as_str),
            Some("vitest run")
        );
        assert!(found.commands.iter().any(|c| {
            c.kind == "typecheck"
                && c.command == argv(&["pnpm", "--dir", "apps/admin", "run", "typecheck"])
        }));
        assert!(found.commands.iter().any(|c| {
            c.kind == "build"
                && c.command == argv(&["go", "build", "./..."])
                && c.note.contains("clients/cli/go.mod")
        }));
    }
}
