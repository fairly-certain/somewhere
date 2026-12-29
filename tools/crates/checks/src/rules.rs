//! Path placement rules outside crates and Go packages.

use std::collections::BTreeMap;

use crate::targets::{ALL, Target, empty_target};

/// Folder holding crash-sweep scenario YAML fixtures.
pub const FIXTURES: &str = "docs/proposals/forge/core-platform/fixtures";
/// Folder holding findings and implementation logs.
pub const REGISTERS: &str = "docs/proposals/forge/core-platform";
/// Rule name for TLA+ models and their checker.
pub const MODELS_RULE: &str = "the TLA+ models and their checker";
/// Rule name for TypeScript SDKs, providers, and blueprints.
pub const TYPESCRIPT_RULE: &str = "the TypeScript SDKs, providers and blueprints";

/// Returns true when `p` is a register entry, template, or index file.
pub(crate) fn register_file(p: &str) -> bool {
    p.starts_with("docs/proposals/forge/core-platform/findings/")
        || p.starts_with("docs/proposals/forge/core-platform/implementation-log/")
        || p == "docs/proposals/forge/core-platform/findings.md"
        || p == "docs/proposals/forge/core-platform/implementation-log.md"
}

/// Path classification rule outside crates and Go packages.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// Human-readable rule name.
    pub name: &'static str,
    /// Matcher function.
    pub matches: fn(&str) -> bool,
    /// Target triggered when this rule matches.
    pub target: Target,
}

fn match_kill_driver(p: &str) -> bool {
    p.starts_with("tools/internal/gates/docker_kill") || p.starts_with("tools/internal/gates/live_")
}
fn match_gates(p: &str) -> bool {
    p.starts_with("tools/internal/gates/")
}
fn match_eval_harness(p: &str) -> bool {
    p.starts_with("tools/cmd/sw-eval/") || p.starts_with("tools/internal/eval/")
}
fn match_boundary_policy(p: &str) -> bool {
    p == "boundary.toml"
}
fn match_app_contract(p: &str) -> bool {
    p.starts_with("contract/")
}
fn match_kernel_fixtures(p: &str) -> bool {
    p.starts_with("docs/proposals/forge/core-platform/fixtures/")
}
fn match_spelling(p: &str) -> bool {
    p == "_typos.toml"
}
fn match_nextest(p: &str) -> bool {
    p == ".config/nextest.toml"
}
fn match_mutants(p: &str) -> bool {
    p == ".config/mutants.toml"
}
fn match_gitignore(p: &str) -> bool {
    p == ".gitignore"
}
fn match_workflows(p: &str) -> bool {
    p.starts_with(".github/")
}
fn match_models(p: &str) -> bool {
    p.starts_with("spec/") || p == "tools/scripts/statecharts.sh"
}
fn match_make_and_scripts(p: &str) -> bool {
    p == "Makefile"
        || p == ".golangci.yml"
        || p.starts_with("tools/mk/")
        || p.starts_with("tools/scripts/")
}
fn match_documents(p: &str) -> bool {
    p.starts_with("docs/") || p.starts_with("skills/") || p.ends_with(".html")
}
fn match_guest_images(p: &str) -> bool {
    p.starts_with("guest/images/")
}
fn match_workloads(p: &str) -> bool {
    p.starts_with("workloads/")
}
fn match_somewhere_manifest(p: &str) -> bool {
    p.starts_with(".somewhere/")
}
fn match_fuzz(p: &str) -> bool {
    p.starts_with("fuzz/")
}
fn match_planted(p: &str) -> bool {
    p.starts_with("lint/planted/") || p.starts_with("lint/ast-grep/rust-")
}
fn match_structural_rules(p: &str) -> bool {
    p == "sgconfig.yml" || p.starts_with("lint/ast-grep/") || p.starts_with("lint/ast-grep-tests/")
}
fn match_typescript(p: &str) -> bool {
    p.starts_with("clients/ts/")
        || p.starts_with("sdk/ts/")
        || p.starts_with("providers/compute/")
        || p.starts_with("providers/ingress/")
        || p.starts_with("providers/network/")
        || p.starts_with("testing/bench/")
        || p.starts_with("testing/provider-testcloud/")
        || p.starts_with("blueprints/")
        || p.starts_with("evals/fixtures/gwr-two-branch/")
        || p == "package.json"
        || p == "bun.lock"
}

/// Ordered list of path placement rules; first match wins.
pub const RULES: &[Rule] = &[
    Rule {
        name: "the gates' kill driver",
        matches: match_kill_driver,
        target: Target {
            kill: &[ALL],
            gates: true,
            ..empty_target()
        },
    },
    Rule {
        name: "the gates",
        matches: match_gates,
        target: Target {
            gates: true,
            ..empty_target()
        },
    },
    Rule {
        name: "the evaluation's harness tests",
        matches: match_eval_harness,
        target: Target {
            gates: true,
            ..empty_target()
        },
    },
    Rule {
        name: "the boundary policy",
        matches: match_boundary_policy,
        target: Target {
            make: &["rust-boundary"],
            ..empty_target()
        },
    },
    Rule {
        name: "the app contract",
        matches: match_app_contract,
        target: Target {
            make: &["rust-contract-check", "contract-check", "compat-check"],
            gates: true,
            ..empty_target()
        },
    },
    Rule {
        name: "the kernel's fixtures",
        matches: match_kernel_fixtures,
        target: Target {
            why: "the fixtures' readers",
            make: &["contract-check"],
            tests: &[&[
                "-p",
                "sw-contract",
                "-p",
                "sw-transport",
                "-p",
                "sw-kernel",
                "-p",
                "sw-core",
                "-p",
                "sw-client-core",
            ]],
            ..empty_target()
        },
    },
    Rule {
        name: "the spelling exceptions",
        matches: match_spelling,
        target: Target {
            make: &["spellcheck"],
            ..empty_target()
        },
    },
    Rule {
        name: "the Rust test runner's configuration",
        matches: match_nextest,
        target: Target {
            why: "how every Rust test runs",
            sweep: &[ALL],
            tests: &[&["--workspace"]],
            ..empty_target()
        },
    },
    Rule {
        name: "the mutants configuration",
        matches: match_mutants,
        target: empty_target(),
    },
    Rule {
        name: "the ignore list",
        matches: match_gitignore,
        target: empty_target(),
    },
    Rule {
        name: "the workflows",
        matches: match_workflows,
        target: Target {
            make: &["workflow-lint", "workflow-audit"],
            ..empty_target()
        },
    },
    Rule {
        name: MODELS_RULE,
        matches: match_models,
        target: Target {
            why: "the rules the models' .cfg files name",
            make: &["statecharts"],
            tests: &[&["-p", "sw-scenario", "--test", "statechart"]],
            ..empty_target()
        },
    },
    Rule {
        name: "Makefile, its included files and the scripts",
        matches: match_make_and_scripts,
        target: empty_target(),
    },
    Rule {
        name: "the documents",
        matches: match_documents,
        target: empty_target(),
    },
    Rule {
        name: "the guest image recipes",
        matches: match_guest_images,
        target: Target {
            make: &["image-lint"],
            ..empty_target()
        },
    },
    Rule {
        name: "the workload assets and helpers",
        matches: match_workloads,
        target: empty_target(),
    },
    Rule {
        name: "the repo workload manifest",
        matches: match_somewhere_manifest,
        target: empty_target(),
    },
    Rule {
        name: "the fuzz targets",
        matches: match_fuzz,
        target: Target {
            live: &["make rust-fuzz, which is not a gate"],
            ..empty_target()
        },
    },
    Rule {
        name: "the planted proofs of the Rust bans",
        matches: match_planted,
        target: Target {
            make: &["lint-planted"],
            ..empty_target()
        },
    },
    Rule {
        name: "the structural rules",
        matches: match_structural_rules,
        target: empty_target(),
    },
    Rule {
        name: TYPESCRIPT_RULE,
        matches: match_typescript,
        target: empty_target(),
    },
];

/// Returns the first rule matching `path`.
pub fn rule_for(path: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| (r.matches)(path))
}

/// Returns the target associated with a named rule.
pub(crate) fn rule_target(name: &str) -> Target {
    RULES
        .iter()
        .find(|r| r.name == name)
        .map(|r| r.target)
        .unwrap_or_else(empty_target)
}

/// Returns matched rule names ordered by [`RULES`].
pub(crate) fn sorted_rules(hit: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut out: Vec<String> = hit.keys().cloned().collect();
    out.sort_by_key(|name| {
        RULES
            .iter()
            .position(|r| r.name == name)
            .unwrap_or(RULES.len())
    });
    out
}
