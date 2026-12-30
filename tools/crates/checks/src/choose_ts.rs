//! TypeScript test and typecheck planning helpers.

use std::collections::BTreeSet;

use crate::classify::Change;
use crate::targets::TYPESCRIPT_RULE;
use crate::tier::{Group, Inputs, Planner, Step, TYPESCRIPT_CHAIN, listed};

pub(crate) fn choose_typescript(b: &mut Planner, in_data: &Inputs<'_>, c: &Change) {
    let Some(files) = c.rules.get(TYPESCRIPT_RULE) else {
        return;
    };
    if files.is_empty() {
        return;
    }
    if in_data.tools.bun.is_empty() {
        b.say(format!(
            "TypeScript: {} changed, but bun is not installed; skipping bun test",
            listed(files)
        ));
        return;
    }
    let test_dirs = ts_test_targets(files);
    let typecheck_dirs = ts_typecheck_targets(files, in_data.exists);
    if test_dirs.is_empty() && typecheck_dirs.is_empty() {
        return;
    }
    let chain = if in_data.exists.is_some_and(|e| e("bun.lock")) {
        b.say(
            "TypeScript: bun.lock present: bun install --frozen-lockfile --offline before bun test",
        );
        b.add(Step {
            group: Group::First,
            chain: TYPESCRIPT_CHAIN.to_owned(),
            concurrent: true,
            critical: false,
            dir: String::new(),
            env: Vec::new(),
            why: "populate TypeScript dependencies offline before bun test".to_owned(),
            args: vec![
                in_data.tools.bun.clone(),
                "install".to_owned(),
                "--frozen-lockfile".to_owned(),
                "--offline".to_owned(),
            ],
        });
        TYPESCRIPT_CHAIN.to_owned()
    } else {
        String::new()
    };
    if !test_dirs.is_empty() {
        b.say(format!(
            "TypeScript: {} changed: bun test --parallel over {}",
            listed(files),
            listed(&test_dirs)
        ));
        let mut args = vec![
            in_data.tools.bun.clone(),
            "test".to_owned(),
            "--parallel".to_owned(),
            "--timeout".to_owned(),
            "15000".to_owned(),
        ];
        args.extend(test_dirs);
        b.add(Step {
            group: Group::First,
            chain: chain.clone(),
            concurrent: true,
            critical: false,
            dir: String::new(),
            env: Vec::new(),
            why: "TypeScript tests for the changed client and tooling packages".to_owned(),
            args,
        });
    }
    for pkg_dir in typecheck_dirs {
        b.add(Step {
            group: Group::First,
            chain: chain.clone(),
            concurrent: true,
            critical: false,
            dir: pkg_dir.clone(),
            env: Vec::new(),
            why: format!("TypeScript typecheck (tsc --noEmit) for {pkg_dir}"),
            args: vec![
                in_data.tools.bun.clone(),
                "x".to_owned(),
                "tsc".to_owned(),
                "--noEmit".to_owned(),
            ],
        });
    }
}

pub(crate) fn ts_typecheck_targets(
    files: &[String],
    exists: Option<crate::tier::ExistsFn<'_>>,
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let is_ts = |f: &str| f.ends_with(".ts") || f.ends_with(".tsx");
    let has_ts_pkg = |dir: &str, file: &str| {
        if is_ts(file) {
            return true;
        }
        exists.is_some_and(|e| e(&format!("{dir}/package.json")))
    };
    let mut add = |dir: String, required: bool| {
        if !required && exists.is_some_and(|e| !e(&format!("{dir}/tsconfig.json"))) {
            return;
        }
        seen.insert(dir);
    };
    for f in files {
        if f.starts_with("clients/ts/") {
            add("clients/ts".to_owned(), has_ts_pkg("clients/ts", f));
        }
    }
    seen.into_iter().collect()
}

pub(crate) fn ts_test_targets(files: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for f in files {
        if f == "package.json" || f == "bun.lock" || f.starts_with("clients/ts/") {
            seen.insert("clients/ts/test".to_owned());
        } else if f.starts_with("testing/bench/") {
            seen.insert("testing/bench/test".to_owned());
        } else if f.starts_with("evals/fixtures/gwr-two-branch/") {
            seen.insert("evals/fixtures/gwr-two-branch/test".to_owned());
        }
    }
    seen.into_iter().collect()
}

pub(crate) fn ts_provider_conform(_b: &mut Planner, _in_data: &Inputs<'_>, _c: &Change) {}
