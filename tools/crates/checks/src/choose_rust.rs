//! Rust compile, format, clippy, and test planning for `check`, `smoke`, and `targeted`.

use std::collections::BTreeMap;

use crate::classify::{Change, dependants_of, has_rust_rule12_file, reverse_dependants_of};
use crate::targets::{SURFACE_API_CRATES, WIRING_CRATES, WIRING_ROWS, feature_tests};
use crate::tier::{
    Crate, Group, Inputs, Planner, Step, Tier, clippy_args, listed, package_flags,
    rust_test_command,
};

pub(crate) fn add_rust_compile(
    b: &mut Planner,
    tier: Tier,
    in_data: &Inputs<'_>,
    c: &Change,
    changed: &[String],
) {
    if tier == Tier::Smoke && c.workspace.is_empty() && !changed.is_empty() {
        let changed_refs: Vec<&str> = changed.iter().map(String::as_str).collect();
        let mut args: Vec<String> = ["cargo", "check", "--locked", "--all-targets"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        args.extend(package_flags(&changed_refs));
        b.add(Step {
            group: Group::Rust,
            critical: true,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "compile the changed crates and their tests".to_owned(),
            args,
        });
        let mut rev_deps = reverse_dependants_of(&in_data.crates, &c.crates);
        if in_data.goos == "darwin" {
            rev_deps.retain(|n| n != "sw-guestd");
        }
        if !rev_deps.is_empty() {
            let any_lib = rev_deps
                .iter()
                .any(|name| in_data.crates.iter().any(|cr| cr.name == *name && cr.lib));
            let mut rargs = vec![
                "cargo".to_owned(),
                "check".to_owned(),
                "--locked".to_owned(),
            ];
            if any_lib {
                rargs.push("--lib".to_owned());
            }
            rargs.push("--bins".to_owned());
            let rev_refs: Vec<&str> = rev_deps.iter().map(String::as_str).collect();
            rargs.extend(package_flags(&rev_refs));
            b.add(Step {
                group: Group::Rust,
                critical: true,
                chain: String::new(),
                concurrent: false,
                dir: String::new(),
                env: Vec::new(),
                why: "compile downstream crates (lib and bins)".to_owned(),
                args: rargs,
            });
        }
    } else {
        let mut check: Vec<String> = ["cargo", "check", "--workspace", "--all-targets", "--locked"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        if in_data.goos == "darwin" {
            check.push("--exclude".to_owned());
            check.push("sw-guestd".to_owned());
        }
        b.add(Step {
            group: Group::Rust,
            critical: true,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "compile every crate and its tests".to_owned(),
            args: check,
        });
    }
}

pub(crate) fn add_rust_checks(
    b: &mut Planner,
    tier: Tier,
    in_data: &Inputs<'_>,
    c: &Change,
    changed: &[String],
) -> Option<Step> {
    let by_name: BTreeMap<&str, &Crate> = in_data
        .crates
        .iter()
        .map(|cr| (cr.name.as_str(), cr))
        .collect();
    let dependants = dependants_of(&in_data.crates, &c.crates);
    let mut format_step: Option<Step> = None;
    if !c.workspace.is_empty() {
        b.say(format!(
            "Rust: workspace files changed ({}): format and lint every crate; tests of changed crates only ({})",
            listed(&c.workspace),
            listed(changed)
        ));
        format_step = Some(Step {
            group: Group::First,
            concurrent: true,
            critical: false,
            chain: String::new(),
            dir: String::new(),
            env: Vec::new(),
            why: "format of every crate".to_owned(),
            args: vec![
                "cargo".to_owned(),
                "fmt".to_owned(),
                "--all".to_owned(),
                "--check".to_owned(),
            ],
        });
        b.add(Step {
            group: Group::Rust,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "lint every crate".to_owned(),
            args: clippy_args(&in_data.goos, &[]),
        });
    } else if !changed.is_empty() {
        b.say(format!(
            "Rust: crates changed: {}; their direct dependants, unit tests only: {}",
            listed(changed),
            listed(&dependants)
        ));
        let refs: Vec<&str> = changed.iter().map(String::as_str).collect();
        let mut fargs = vec!["cargo".to_owned(), "fmt".to_owned(), "--check".to_owned()];
        fargs.extend(package_flags(&refs));
        format_step = Some(Step {
            group: Group::First,
            concurrent: true,
            critical: false,
            chain: String::new(),
            dir: String::new(),
            env: Vec::new(),
            why: "format of the changed crates".to_owned(),
            args: fargs,
        });
        b.add(Step {
            group: Group::Rust,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "lint the changed crates".to_owned(),
            args: clippy_args(&in_data.goos, changed),
        });
    } else {
        b.say("Rust: no crate changed");
    }

    if !changed.is_empty() {
        let refs: Vec<&str> = changed.iter().map(String::as_str).collect();
        b.add(Step {
            group: Group::Rust,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "the changed crates' tests".to_owned(),
            args: rust_test_command(&refs, &[], &[]),
        });
    }
    for name in changed {
        if let Some(features) = feature_tests(name) {
            let joined = features.join(",");
            b.add(Step {
                group: Group::Rust,
                critical: false,
                chain: String::new(),
                concurrent: false,
                dir: String::new(),
                env: Vec::new(),
                why: format!("{name}'s tests with {joined}"),
                args: rust_test_command(&[name.as_str()], &["--features", &joined], &[]),
            });
        }
    }
    if tier == Tier::Smoke && changed.iter().any(|n| WIRING_CRATES.contains(&n.as_str())) {
        let wc: Vec<String> = WIRING_CRATES.iter().map(|s| (*s).to_owned()).collect();
        b.say(format!(
            "Rust: swd's daemon-wiring rows on the real binaries, for a change to {}",
            listed(&wc)
        ));
        b.add(Step {
            group: Group::Rust,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "swd's daemon-wiring rows on the real swd-harness".to_owned(),
            args: rust_test_command(&["swd"], WIRING_ROWS, &[]),
        });
    }
    if tier == Tier::Smoke && has_rust_rule12_file(&in_data.changed) {
        b.add(Step {
            group: Group::Rust,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "sw-boundary Rule 12 file-size ceiling check for changed Rust files".to_owned(),
            args: vec![
                "cargo",
                "test",
                "--locked",
                "-p",
                "sw-boundary",
                "--test",
                "boundary",
                "every_file_keeps_its_size_limit",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        });
    }
    if tier == Tier::Smoke
        && changed
            .iter()
            .any(|n| SURFACE_API_CRATES.contains(&n.as_str()))
    {
        b.add(Step {
            group: Group::Rust,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "sw-boundary public API listing check for changed surface crates".to_owned(),
            args: vec![
                "cargo",
                "test",
                "--locked",
                "-p",
                "sw-boundary",
                "--test",
                "api",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        });
    }
    let mut with_lib = Vec::new();
    let mut without_lib = Vec::new();
    for d in &dependants {
        if by_name.get(d.as_str()).is_some_and(|cr| cr.lib) {
            with_lib.push(d.as_str());
        } else {
            without_lib.push(d.clone());
        }
    }
    if !with_lib.is_empty() {
        b.add(Step {
            group: Group::Rust,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "the direct dependants' unit tests".to_owned(),
            args: rust_test_command(&with_lib, &["--lib"], &[]),
        });
    }
    if !without_lib.is_empty() {
        b.say(format!(
            "Rust: dependants with no library, so no unit tests in smoke: {}",
            listed(&without_lib)
        ));
    }
    if !c.rust_read.is_empty() {
        let readers: Vec<String> = c
            .rust_readers
            .iter()
            .filter(|name| !changed.contains(*name))
            .cloned()
            .collect();
        if !readers.is_empty() {
            let refs: Vec<&str> = readers.iter().map(String::as_str).collect();
            b.say(format!(
                "Rust: data files whose readers' tests run ({}): {}",
                listed(&c.rust_read),
                listed(&readers)
            ));
            b.add(Step {
                group: Group::Rust,
                concurrent: false,
                critical: false,
                chain: String::new(),
                dir: String::new(),
                env: Vec::new(),
                why: "the Rust crate tests that read the changed data files".to_owned(),
                args: rust_test_command(&refs, &[], &[]),
            });
        }
    }
    format_step
}
