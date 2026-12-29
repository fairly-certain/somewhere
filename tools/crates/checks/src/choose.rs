//! Check-tier planner entrypoint (`choose`) for `check`, `smoke`, and `targeted`.

use crate::choose_go::add_go_checks;
use crate::choose_rust::{add_rust_checks, add_rust_compile};
use crate::choose_targeted::choose_targeted;
use crate::choose_ts::choose_typescript;
use crate::classify::{
    AST_GREP_TEST, Change, RUNTIME_INSTALL_TEST, affected_go_build_modules, ast_grep_input,
    classify, existing, go_build_needed, paired_shell_tests, phase_line, runtime_install_input,
    rust_check_needed, sort_steps,
};
use crate::targets::{MODELS_RULE, register_file, rule_target};
use crate::tier::{
    AST_GREP_CACHE, GO_COMPILE_DIR, Group, Inputs, Plan, Planner, Step, Tier,
    changed_go_module_dirs, group_by_module, listed, package_flags, rust_test_args,
    rust_test_command, short_paths, sorted_keys,
};

const WIRING_CHECK_PATTERN: &str = "^Test(DockerSocketFallbackParity|ComputeProviderPackageScriptsAndCLIWiring|ComputeProviderAllocatableLifecycleVerbCoupling|ComputeProviderSDKAndMockPortability|ComputeProviderUpstreamContractManifests|ComputeProviderFileTransferContract|IngressAndNetworkProviderPackageScripts|TypeScriptPackagesHaveTsconfigCoverage|RecurringCapabilitiesNotSubmittedByCLI|CLITimeoutFlagsAcceptDurations|CLIOpResultReadsHydrateSpilledArtifacts|VPNGatewayPrefixAndSocketParity|SwNetdPackagingParity|BundleRoleConformanceMatrixParity)$";

const BUNDLE_ROLE_PARITY_FILES: &[&str] = &[
    "daemon/extensions/src/roles/kinds.rs",
    "daemon/extensions/src/roles.rs",
    "daemon/extensions/src/manifest.rs",
    "testing/conformance/src/bundle_matrix.rs",
];

/// Builds the check plan for `tier` given collected `in_data`.
pub fn choose(tier: Tier, in_data: &Inputs<'_>) -> Plan {
    let c = classify(in_data);
    let mut b = Planner::new(tier);
    b.say(format!(
        "{} files changed since {}",
        in_data.changed.len(),
        in_data.base
    ));

    let mut changed = sorted_keys(&c.crates);
    if in_data.goos == "darwin" {
        changed.retain(|n| n != "sw-guestd");
    }
    let pkgs = sorted_keys(&c.packages);
    let go_mod_dirs = changed_go_module_dirs(&c.go_all);

    if tier == Tier::Check {
        choose_check(&mut b, in_data, &c, &changed, &pkgs, &go_mod_dirs);
        sort_steps(&mut b.plan);
        let line = phase_line(&b.plan.steps);
        b.say(format!("Order: {line}"));
        return b.plan;
    }

    if rust_check_needed(&c) {
        add_rust_compile(&mut b, tier, in_data, &c, &changed);
    }
    if go_build_needed(&c) {
        for m in affected_go_build_modules(&c) {
            b.add(Step {
                group: Group::Go,
                critical: true,
                concurrent: true,
                chain: String::new(),
                dir: m.dir.to_owned(),
                env: Vec::new(),
                why: format!(
                    "compile every Go package and link every command in {}",
                    m.dir
                ),
                args: vec![
                    "go".to_owned(),
                    "build".to_owned(),
                    "-buildvcs=false".to_owned(),
                    "-o".to_owned(),
                    GO_COMPILE_DIR.to_owned(),
                    "./...".to_owned(),
                ],
            });
        }
    }

    let format_step = add_rust_checks(&mut b, tier, in_data, &c, &changed);
    add_go_checks(&mut b, tier, in_data, &c, &pkgs, &go_mod_dirs);
    add_first_group_checks(&mut b, tier, in_data, &c, format_step);
    choose_models(&mut b, &c);
    choose_typescript(&mut b, in_data, &c);
    wiring_checks(&mut b, in_data);
    if tier == Tier::Targeted {
        choose_targeted(&mut b, in_data, &c, &changed);
    } else if !c.unplaced.is_empty() {
        b.say(format!(
            "Unplaced: {}: smoke checks only their spelling",
            listed(&c.unplaced)
        ));
    }
    if tier == Tier::Smoke {
        b.say("No sweep and no live gate: make targeted runs the sweep files and gates the change reaches");
    }
    sort_steps(&mut b.plan);
    let line = phase_line(&b.plan.steps);
    b.say(format!("Order: {line}"));
    b.plan
}

fn add_first_group_checks(
    b: &mut Planner,
    tier: Tier,
    in_data: &Inputs<'_>,
    c: &Change,
    format_step: Option<Step>,
) {
    let shell = existing(in_data, &c.shell);
    if !shell.is_empty() {
        for f in &shell {
            b.add(Step {
                group: Group::First,
                concurrent: true,
                critical: false,
                chain: String::new(),
                dir: String::new(),
                env: Vec::new(),
                why: "shell syntax".to_owned(),
                args: vec!["bash".to_owned(), "-n".to_owned(), f.clone()],
            });
        }
        if in_data.tools.shellcheck {
            let mut args = vec![
                "shellcheck".to_owned(),
                "-x".to_owned(),
                "-e".to_owned(),
                "SC1091".to_owned(),
            ];
            args.extend(shell);
            b.add(Step {
                group: Group::First,
                concurrent: true,
                critical: false,
                chain: String::new(),
                dir: String::new(),
                env: Vec::new(),
                why: "shellcheck the changed scripts".to_owned(),
                args,
            });
        } else {
            b.say("Shell: shellcheck is not on PATH; make shellcheck runs it in Docker");
        }
    }

    let ast_args = if tier == Tier::Smoke {
        b.say(format!(
            "ast-grep: the rules under lint/ast-grep over the whole tree, on every change; a tracked file that passed the same rules unchanged is not scanned again ({AST_GREP_CACHE})"
        ));
        vec![
            "tools/scripts/ast-grep.sh".to_owned(),
            "--cache".to_owned(),
            AST_GREP_CACHE.to_owned(),
            ".".to_owned(),
        ]
    } else {
        b.say(
            "ast-grep: the rules under lint/ast-grep over every file of the tree, on every change",
        );
        vec!["tools/scripts/ast-grep.sh".to_owned(), ".".to_owned()]
    };
    b.add(Step {
        group: Group::First,
        critical: true,
        concurrent: true,
        chain: String::new(),
        dir: String::new(),
        env: vec![format!("AST_GREP_VERSION={}", in_data.tools.ast_grep)],
        why: "the structural rules under lint/ast-grep".to_owned(),
        args: ast_args,
    });
    if in_data.changed.iter().any(|p| ast_grep_input(p)) {
        b.say(format!(
            "ast-grep: the script, its test or the rules changed: {AST_GREP_TEST}, about 1 s"
        ));
        b.add(Step {
            group: Group::First,
            concurrent: true,
            critical: false,
            chain: String::new(),
            dir: String::new(),
            env: Vec::new(),
            why: "the structural rules' script: its file list and its cache".to_owned(),
            args: vec![AST_GREP_TEST.to_owned()],
        });
    }
    if in_data.changed.iter().any(|p| runtime_install_input(p)) {
        b.say(format!(
            "Runtime install: the script or its test changed: {RUNTIME_INSTALL_TEST}, about 20 s"
        ));
        b.add(Step {
            group: Group::First,
            concurrent: true,
            critical: false,
            chain: String::new(),
            dir: String::new(),
            env: Vec::new(),
            why: "the runtime install script's refusals and its check after the restart".to_owned(),
            args: vec![RUNTIME_INSTALL_TEST.to_owned()],
        });
    }
    for test_path in paired_shell_tests(in_data) {
        b.say(format!("Shell test: {test_path}"));
        b.add(Step {
            group: Group::First,
            concurrent: true,
            critical: false,
            chain: String::new(),
            dir: String::new(),
            env: Vec::new(),
            why: format!("shell script test {test_path}"),
            args: vec![test_path],
        });
    }
    let existing_files = existing(in_data, &in_data.changed);
    if !existing_files.is_empty() {
        let mut args = vec![
            "uvx".to_owned(),
            format!("typos@{}", in_data.tools.typos),
            "--format".to_owned(),
            "brief".to_owned(),
            "--force-exclude".to_owned(),
        ];
        args.extend(existing_files);
        b.add(Step {
            group: Group::First,
            concurrent: true,
            critical: false,
            chain: String::new(),
            dir: String::new(),
            env: Vec::new(),
            why: "spelling of the changed files".to_owned(),
            args,
        });
    }
    if let Some(fmt_step) = format_step {
        b.add(fmt_step);
    }
    let register_count = in_data.changed.iter().filter(|p| register_file(p)).count();
    if register_count > 0 {
        b.say(format!(
            "Registers: {register_count} files of the findings or the implementation log changed: make registers-lint"
        ));
        b.add(Step {
            group: Group::First,
            concurrent: true,
            critical: false,
            chain: String::new(),
            dir: String::new(),
            env: Vec::new(),
            why: "the register entries the change touches, and no hand edit of an index".to_owned(),
            args: vec!["make".to_owned(), "registers-lint".to_owned()],
        });
    }
}

fn choose_check(
    b: &mut Planner,
    in_data: &Inputs<'_>,
    c: &Change,
    changed: &[String],
    pkgs: &[String],
    go_mod_dirs: &[String],
) {
    if !c.workspace.is_empty() {
        let mut check: Vec<String> = ["cargo", "check", "--workspace", "--locked"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        if in_data.goos == "darwin" {
            check.push("--exclude".to_owned());
            check.push("sw-guestd".to_owned());
        }
        b.say(format!(
            "Rust: workspace files changed ({}): compile workspace",
            listed(&c.workspace)
        ));
        b.add(Step {
            group: Group::Rust,
            critical: true,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: "compile every crate".to_owned(),
            args: check,
        });
    } else if !changed.is_empty() {
        b.say(format!(
            "Rust: inner-loop check and tests for {} only (no dependants, clippy or ast-grep)",
            listed(changed)
        ));
        let refs: Vec<&str> = changed.iter().map(String::as_str).collect();
        let mut args: Vec<String> = ["cargo", "check", "--locked", "--all-targets"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        args.extend(package_flags(&refs));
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
    } else {
        b.say("Rust: no crate changed");
    }

    if !go_mod_dirs.is_empty() {
        b.say(format!(
            "Go: go.mod or go.sum changed: build every package in {}",
            listed(go_mod_dirs)
        ));
        for mod_dir in go_mod_dirs {
            b.add(Step {
                group: Group::Go,
                critical: true,
                concurrent: true,
                chain: String::new(),
                dir: mod_dir.clone(),
                env: Vec::new(),
                why: format!("compile every Go package and link every command in {mod_dir}"),
                args: vec![
                    "go".to_owned(),
                    "build".to_owned(),
                    "-buildvcs=false".to_owned(),
                    "-o".to_owned(),
                    GO_COMPILE_DIR.to_owned(),
                    "./...".to_owned(),
                ],
            });
        }
    } else if !pkgs.is_empty() {
        b.say(format!(
            "Go: inner-loop tests for {} only (no importers or lint)",
            listed(&short_paths(pkgs))
        ));
        for g in group_by_module(pkgs) {
            let mut args = vec!["go".to_owned(), "test".to_owned()];
            args.extend(g.rels);
            b.add(Step {
                group: Group::Go,
                concurrent: true,
                critical: false,
                chain: String::new(),
                dir: g.module.dir.to_owned(),
                env: Vec::new(),
                why: "the changed packages' tests".to_owned(),
                args,
            });
        }
    } else {
        b.say("Go: no package changed");
    }
}

fn choose_models(b: &mut Planner, c: &Change) {
    let Some(files) = c.rules.get(MODELS_RULE) else {
        return;
    };
    if files.is_empty() {
        return;
    }
    let t = rule_target(MODELS_RULE);
    b.say(format!(
        "Models: {} changed: TLC over every model and the statechart test, about 10 s",
        listed(files)
    ));
    for args in t.tests {
        let (flags, test_args) = rust_test_args(args);
        b.add(Step {
            group: Group::Rust,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: format!("{MODELS_RULE}: {}", t.why),
            args: rust_test_command(&[], flags, test_args),
        });
    }
    for target in t.make {
        b.add(Step {
            group: Group::Last,
            critical: false,
            chain: String::new(),
            concurrent: false,
            dir: String::new(),
            env: Vec::new(),
            why: format!("make {target}"),
            args: vec!["make".to_owned(), (*target).to_owned()],
        });
    }
}

fn wiring_checks(b: &mut Planner, in_data: &Inputs<'_>) {
    let matched: Vec<String> = in_data
        .changed
        .iter()
        .filter(|f| {
            BUNDLE_ROLE_PARITY_FILES.contains(&f.as_str())
                || matches!(
                    f.as_str(),
                    "clients/cli/pkg/cli/init_cmd.go"
                        | "clients/cli/pkg/cli/machine.go"
                        | "clients/cli/pkg/cli/provider.go"
                        | "tools/mk/go.mk"
                        | "tools/scripts/render-homebrew-formula.sh"
                )
                || f.starts_with(".github/workflows/")
                || f.starts_with("clients/cli/pkg/updater/")
                || f.starts_with("providers/compute/")
                || f.starts_with("providers/ingress/")
                || f.starts_with("providers/network/")
                || f.starts_with("clients/ts/")
                || f.starts_with("sdk/ts/")
                || f.starts_with("clients/cli/pkg/cli/")
                || f.starts_with("clients/cli/pkg/capability/")
                || f.starts_with("clients/cli/pkg/contract/")
                || f.starts_with("families/")
                || f.starts_with("daemon/swd/src/")
        })
        .cloned()
        .collect();
    if matched.is_empty() {
        return;
    }
    b.say(format!(
        "Wiring: {} changed: cross-lane Docker socket, compute provider, recurring-capability and bundle role matrix wiring checks, and the CLI's timeout-flag and Result-hydration ratchets",
        listed(&matched)
    ));
    b.add(Step {
        group: Group::Go,
        concurrent: true,
        critical: false,
        chain: String::new(),
        dir: "tools".to_owned(),
        env: Vec::new(),
        why: "cross-lane Docker socket parity, compute provider wiring, recurring-capability CLI guard, bundle role kinds vs the conformance matrix, and the CLI's timeout-flag and Result-hydration ratchets".to_owned(),
        args: vec![
            "go".to_owned(),
            "test".to_owned(),
            "./internal/checktier".to_owned(),
            "-run".to_owned(),
            WIRING_CHECK_PATTERN.to_owned(),
        ],
    });
}
