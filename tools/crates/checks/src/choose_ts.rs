//! TypeScript test, typecheck, and mock provider conformance planning helpers.

use std::collections::BTreeSet;

use crate::classify::Change;
use crate::targets::TYPESCRIPT_RULE;
use crate::tier::{Group, Inputs, PROVIDER_CONFORM_CHAIN, Planner, Step, TYPESCRIPT_CHAIN, listed};

const LIVE_CONFORM_PROVIDERS: &[&str] = &["boxlite", "podman"];

const KNOWN_MOCK_CONFORM_PROVIDERS: &[&str] = &[
    "blaxel",
    "boat",
    "browser-unkernel",
    "daytona",
    "e2b",
    "exe",
    "fly-machines",
    "fly-sprites",
    "freestyle",
    "gcp",
    "instabox",
    "lima",
    "modal",
    "unikraft-cloud",
    "vercel",
];

fn alternate_mock_conform_file(kind: &str) -> Option<&'static str> {
    match kind {
        "fly-machines" => Some("mock-fly.ts"),
        _ => None,
    }
}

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
            why: "TypeScript tests for the changed SDKs, providers and blueprints".to_owned(),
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
        } else if let Some(rest) = f.strip_prefix("sdk/ts/") {
            if let Some((pkg, _)) = rest.split_once('/')
                && !pkg.is_empty()
            {
                let dir = format!("sdk/ts/{pkg}");
                add(dir.clone(), has_ts_pkg(&dir, f));
            }
        } else if let Some(rest) = f.strip_prefix("providers/compute/") {
            if let Some((pkg, sub)) = rest.split_once('/')
                && !pkg.is_empty()
            {
                let dir = format!("providers/compute/{pkg}");
                add(dir.clone(), has_ts_pkg(&dir, f));
                if sub.starts_with("bridge/") {
                    let bridge_dir = format!("{dir}/bridge");
                    let has_any = exists.is_none_or(|e| {
                        e(&format!("{bridge_dir}/tsconfig.json"))
                            || e(&format!("{bridge_dir}/package.json"))
                    });
                    if has_any {
                        let req = exists.is_some_and(|e| e(&format!("{bridge_dir}/package.json")));
                        add(bridge_dir, req);
                    }
                }
            }
        } else if let Some(rest) = f.strip_prefix("providers/ingress/") {
            if let Some((pkg, _)) = rest.split_once('/')
                && !pkg.is_empty()
            {
                let dir = format!("providers/ingress/{pkg}");
                add(dir.clone(), has_ts_pkg(&dir, f));
            }
        } else if let Some(rest) = f.strip_prefix("providers/network/")
            && let Some((pkg, _)) = rest.split_once('/')
            && !pkg.is_empty()
        {
            let dir = format!("providers/network/{pkg}");
            add(dir.clone(), has_ts_pkg(&dir, f));
        }
    }
    seen.into_iter().collect()
}

pub(crate) fn ts_test_targets(files: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for f in files {
        if f == "package.json" || f == "bun.lock" {
            seen.insert("clients/ts/test".to_owned());
            seen.insert("sdk/ts/provider-sdk/test".to_owned());
            seen.insert("sdk/ts/alchemy/test".to_owned());
            seen.insert("providers/compute".to_owned());
            seen.insert("providers/ingress".to_owned());
            seen.insert("providers/network".to_owned());
        } else if f.starts_with("clients/ts/") {
            seen.insert("clients/ts/test".to_owned());
            seen.insert("sdk/ts/alchemy/test".to_owned());
        } else if f.starts_with("sdk/ts/provider-sdk/") {
            seen.insert("sdk/ts/provider-sdk/test".to_owned());
            seen.insert("providers/compute".to_owned());
            seen.insert("providers/ingress".to_owned());
            seen.insert("providers/network".to_owned());
        } else if f.starts_with("sdk/ts/alchemy/") || f.starts_with("blueprints/") {
            seen.insert("sdk/ts/alchemy/test".to_owned());
        } else if let Some(rest) = f.strip_prefix("providers/compute/") {
            if let Some((pkg, _)) = rest.split_once('/')
                && !pkg.is_empty()
            {
                seen.insert(format!("providers/compute/{pkg}/test"));
            }
        } else if let Some(rest) = f.strip_prefix("providers/ingress/") {
            if let Some((pkg, _)) = rest.split_once('/')
                && !pkg.is_empty()
            {
                seen.insert(format!("providers/ingress/{pkg}/test"));
            }
        } else if let Some(rest) = f.strip_prefix("providers/network/") {
            if let Some((pkg, _)) = rest.split_once('/')
                && !pkg.is_empty()
            {
                seen.insert(format!("providers/network/{pkg}/test"));
            }
        } else if f.starts_with("testing/bench/") {
            seen.insert("testing/bench/test".to_owned());
        } else if f.starts_with("testing/provider-testcloud/") {
            seen.insert("sdk/ts/provider-sdk/test".to_owned());
        } else if f.starts_with("evals/fixtures/gwr-two-branch/") {
            seen.insert("evals/fixtures/gwr-two-branch/test".to_owned());
        }
    }
    seen.into_iter().collect()
}

fn has_mock_conform_fixture(
    kind: &str,
    exists: crate::tier::ExistsFn<'_>,
    read_dir: Option<crate::tier::ReadDirFn<'_>>,
) -> bool {
    let test_dir = format!("providers/compute/{kind}/test");
    if exists(&format!("{test_dir}/mock-{kind}.ts")) {
        return true;
    }
    if let Some(alt) = alternate_mock_conform_file(kind)
        && exists(&format!("{test_dir}/{alt}"))
    {
        return true;
    }
    if let Some(rd) = read_dir
        && let Some(names) = rd(&test_dir)
    {
        for name in names {
            if name.starts_with("mock-")
                && name.ends_with(".ts")
                && exists(&format!("{test_dir}/{name}"))
            {
                return true;
            }
        }
    }
    false
}

pub(crate) fn ts_conform_targets(
    files: &[String],
    exists: Option<crate::tier::ExistsFn<'_>>,
    read_dir: Option<crate::tier::ReadDirFn<'_>>,
) -> Vec<String> {
    let Some(exists) = exists else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut add = |kind: &str| {
        if kind.is_empty() || LIVE_CONFORM_PROVIDERS.contains(&kind) {
            return;
        }
        if exists(&format!("providers/compute/{kind}/test/conform.ts"))
            && has_mock_conform_fixture(kind, exists, read_dir)
        {
            seen.insert(kind.to_owned());
        }
    };
    for f in files {
        if let Some(rest) = f.strip_prefix("providers/compute/") {
            if let Some((kind, _)) = rest.split_once('/') {
                add(kind);
            }
        } else if f.starts_with("sdk/ts/provider-sdk/") {
            for kind in KNOWN_MOCK_CONFORM_PROVIDERS {
                add(kind);
            }
            if let Some(rd) = read_dir
                && let Some(names) = rd("providers/compute")
            {
                for name in names {
                    add(&name);
                }
            }
        }
    }
    seen.into_iter().collect()
}

pub(crate) fn ts_provider_conform(b: &mut Planner, in_data: &Inputs<'_>, c: &Change) {
    let Some(files) = c.rules.get(TYPESCRIPT_RULE) else {
        return;
    };
    if files.is_empty() {
        return;
    }
    let kinds = ts_conform_targets(files, in_data.exists, in_data.read_dir);
    if kinds.is_empty() {
        return;
    }
    if in_data.tools.bun.is_empty() {
        b.say(format!(
            "Provider conform: {} changed, but bun is not installed; skipping test/conform.ts",
            listed(&kinds)
        ));
        return;
    }
    let target_dir = if in_data.cargo_target_dir.trim().is_empty() {
        "target"
    } else {
        in_data.cargo_target_dir.trim()
    };
    let target_slash = target_dir.trim_end_matches('/');
    let conform_bin = format!("{target_slash}/debug/sw-conform");
    let broker_bin = format!("{target_slash}/debug/sw-broker");
    b.say(format!(
        "Provider conform: build sw-conform and sw-broker, then run test/conform.ts for {}",
        listed(&kinds)
    ));
    b.add(Step {
        group: Group::Last,
        chain: PROVIDER_CONFORM_CHAIN.to_owned(),
        critical: false,
        concurrent: false,
        dir: String::new(),
        env: Vec::new(),
        why: "build sw-conform and sw-broker for TypeScript compute provider conformance"
            .to_owned(),
        args: vec![
            "cargo",
            "build",
            "--locked",
            "-p",
            "sw-conform",
            "-p",
            "sw-broker",
            "--bins",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    });
    for kind in kinds {
        let conform_path = format!("providers/compute/{kind}/test/conform.ts");
        b.add(Step {
            group: Group::Last,
            chain: PROVIDER_CONFORM_CHAIN.to_owned(),
            critical: false,
            concurrent: false,
            dir: String::new(),
            env: vec![
                "TMPDIR=/tmp".to_owned(),
                format!("SOMEWHERE_CONFORM={conform_bin}"),
                format!("SOMEWHERE_BROKER={broker_bin}"),
            ],
            why: format!("TypeScript compute provider conformance harness for {kind}"),
            args: vec![in_data.tools.bun.clone(), conform_path],
        });
    }
}
