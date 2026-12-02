//! Monorepo depth-2 and depth-3 sub-package manifest discovery for `workspace.capsule.v1`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sw_compute::workspace_fs::ReadItem;

use super::{Found, argv, clipped, item};

/// Known manifest filenames discovered in monorepo sub-packages (depth 2 or 3).
const SUB_MANIFEST_NAMES: [&str; 10] = [
    "package.json",
    "Cargo.toml",
    "go.mod",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
];
/// Maximum sub-package manifests read in the single batched ReadRequest, and bytes per file.
const MAX_SUB_MANIFEST_READS: usize = 8;
const SUB_MANIFEST_BYTES: u64 = 4 << 10;
const MAX_SUB_MANIFESTS: usize = 20;

/// Discovers depth-2 and depth-3 sub-package manifests from the already-walked listing
/// (e.g. `web/package.json`, `apps/web/package.json`, `services/api/Cargo.toml`, `crates/core/Cargo.toml`).
pub(super) fn discover_sub_manifests(paths: &BTreeSet<String>) -> Vec<String> {
    let mut found: Vec<(usize, String)> = paths
        .iter()
        .filter_map(|path| {
            let slashes = path.bytes().filter(|&b| b == b'/').count();
            if !(1..=2).contains(&slashes) {
                return None;
            }
            let (dir, file) = path.rsplit_once('/')?;
            if dir
                .split('/')
                .any(|seg| seg.is_empty() || seg.starts_with('.'))
                || !SUB_MANIFEST_NAMES.contains(&file)
            {
                return None;
            }
            Some((slashes, path.clone()))
        })
        .collect();
    found.sort();
    found
        .into_iter()
        .map(|(_, path)| path)
        .take(MAX_SUB_MANIFESTS)
        .collect()
}

/// Queues readable sub-package manifests into the single batched `ReadRequest`.
pub(super) fn read_items(sub_manifests: &[String]) -> Vec<ReadItem> {
    sub_manifests
        .iter()
        .filter(|p| {
            p.rsplit_once('/').is_some_and(|(_, f)| {
                matches!(
                    f,
                    "package.json" | "Cargo.toml" | "go.mod" | "pyproject.toml"
                )
            })
        })
        .take(MAX_SUB_MANIFEST_READS)
        .map(|sub| item(sub, SUB_MANIFEST_BYTES))
        .collect()
}

/// Records ecosystems, prefixed scripts, and fallback commands discovered in sub-packages.
pub(super) fn analyze(
    found: &mut Found,
    sub_manifests: &[String],
    texts: &BTreeMap<String, String>,
    present: &dyn Fn(&str) -> bool,
) {
    let pm = if present("pnpm-lock.yaml") {
        "pnpm"
    } else if present("yarn.lock") {
        "yarn"
    } else if present("bun.lock") || present("bun.lockb") {
        "bun"
    } else {
        "npm"
    };
    for path in sub_manifests {
        let Some((dir, file)) = path.rsplit_once('/') else {
            continue;
        };
        match file {
            "package.json" => {
                found.ecosystem("node");
                let Some(text) = texts.get(path) else {
                    continue;
                };
                let manifest: Value = serde_json::from_str(text).unwrap_or(Value::Null);
                let pkg_pm = manifest["packageManager"]
                    .as_str()
                    .and_then(|p| p.split('@').next())
                    .filter(|p| ["pnpm", "yarn", "bun", "npm"].contains(p))
                    .unwrap_or(pm);
                let scripts = manifest["scripts"].as_object().cloned().unwrap_or_default();
                for (name, body) in &scripts {
                    if let Some(body) = body.as_str() {
                        found.script(format!("{dir}:{name}"), clipped(body));
                    }
                }
                let dir_flag = match pkg_pm {
                    "pnpm" => "--dir",
                    "yarn" | "bun" => "--cwd",
                    _ => "--prefix",
                };
                for (kind, names) in [
                    (
                        "typecheck",
                        &["typecheck", "type-check", "check-types", "tsc"][..],
                    ),
                    ("lint", &["lint"][..]),
                    ("test", &["test", "test:unit"][..]),
                    ("build", &["build"][..]),
                ] {
                    if let Some(name) = names.iter().find(|n| scripts.contains_key(**n)) {
                        found.command(
                            kind,
                            argv(&[pkg_pm, dir_flag, dir, "run", name]),
                            &format!("script {name} in {path}"),
                        );
                    }
                }
            }
            "Cargo.toml" => {
                found.ecosystem("rust");
                found.command(
                    "build",
                    argv(&["cargo", "build", "--manifest-path", path]),
                    path,
                );
                found.command(
                    "test",
                    argv(&["cargo", "test", "--manifest-path", path]),
                    path,
                );
            }
            "go.mod" => {
                found.ecosystem("go");
                let note = format!("{path} (run in {dir})");
                found.command("build", argv(&["go", "build", "./..."]), &note);
                found.command("test", argv(&["go", "test", "./..."]), &note);
            }
            "pyproject.toml" | "setup.py" | "setup.cfg" | "requirements.txt" => {
                found.ecosystem("python");
                if texts.get(path).is_some_and(|t| t.contains("pytest")) {
                    found.command("test", argv(&["pytest", dir]), path);
                }
            }
            "pom.xml" | "build.gradle" | "build.gradle.kts" => {
                found.ecosystem("jvm");
            }
            _ => {}
        }
    }
}
