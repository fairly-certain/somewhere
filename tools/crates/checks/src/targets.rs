//! Static target mapping from changed crates to tests, sweeps, gates, and make targets.

pub use crate::rules::{FIXTURES, MODELS_RULE, REGISTERS, RULES, Rule, TYPESCRIPT_RULE, rule_for};
pub(crate) use crate::rules::{register_file, rule_target, sorted_rules};

/// Sentinel selecting every scenario file or every kill-gate scenario.
pub const ALL: &str = "all";

/// Live Docker kill gate scenarios in execution order.
pub const KILL_SCENARIOS: &[&str] = &[
    "create",
    "restore",
    "start",
    "stop",
    "checkpoint",
    "delete",
    "delete-running",
    "revert",
    "revert-running",
    "fork",
    "retire",
    "pool-reset",
    "pool-fill",
];

pub(crate) const BUNDLE_ROWS: &[&str] = &["create", "stop", "checkpoint"];
pub(crate) const EVERY_FILE: &[&str] = &[ALL];

/// Crates with tests that compile only behind an extra feature.
pub(crate) fn feature_tests(crate_name: &str) -> Option<&'static [&'static str]> {
    match crate_name {
        "sw-kernel" => Some(&["faults"]),
        _ => None,
    }
}

/// Crates whose change runs `swd`'s daemon-wiring rows in smoke.
pub const WIRING_CRATES: &[&str] = &["swd", "sw-harness"];
/// Flags for `swd`'s daemon-wiring rows run.
pub const WIRING_ROWS: &[&str] = &["--features", "harness", "--test", "harness"];

/// Crates whose change runs `sw-conform`'s bundle conformance matrix in targeted.
pub const BUNDLE_MATRIX_CRATES: &[&str] = &["sw-bundle", "sw-extensions", "swd", "sw-conformance"];
/// Flags for the bundle conformance matrix run.
pub const BUNDLE_MATRIX_RUN: &[&str] = &["-p", "sw-conform", "--test", "bundle_conformance_matrix"];

/// Crates whose change runs `sw-boundary --test api` in smoke.
pub const SURFACE_API_CRATES: &[&str] = &[
    "sw-kernel-types",
    "sw-kernel",
    "sw-sdk",
    "sw-claims",
    "sw-conditions",
    "sw-policy",
    "sw-core",
    "sw-contract",
    "sw-boundary",
    "sw-client-core",
    "sw-verb",
];

/// Mapping from a crate or path rule to what targeted runs or suggests.
#[derive(Debug, Clone, Copy, Default)]
pub struct Target {
    /// Short reason.
    pub why: &'static str,
    /// Crash-sweep scenarios or `[ALL]`.
    pub sweep: &'static [&'static str],
    /// Live Docker kill-gate scenarios or `[ALL]`.
    pub kill: &'static [&'static str],
    /// Extra `cargo test --locked` invocations.
    pub tests: &'static [&'static [&'static str]],
    /// Root Makefile targets.
    pub make: &'static [&'static str],
    /// Whether `make swd-rust` must run.
    pub gates: bool,
    /// Rust test name prefixes scoping `SOMEWHERE_GATES_RUN` (empty means all gates).
    pub gates_run: &'static [&'static str],
    /// Live gates suggested for owner approval.
    pub live: &'static [&'static str],
}

pub(crate) const fn empty_target() -> Target {
    Target {
        why: "",
        sweep: &[],
        kill: &[],
        tests: &[],
        make: &[],
        gates: false,
        gates_run: &[],
        live: &[],
    }
}

/// Returns all known workspace crate target entries (including `tools/crates/*` crates).
pub fn all_crate_targets() -> Vec<(&'static str, Target)> {
    let mut out = crate::targets_core::core_and_family_targets();
    out.extend(crate::targets_core::platform_and_tool_targets());
    for name in [
        "sw-forks",
        "sw-ingress-types",
        "sw-peer-transport",
        "sw-sovereign",
        "sw-vpn-types",
        "sw-mobile-session",
        "sw-devices-usb",
        "sw-devices",
        "sw-web-proxy",
        "sw-vpn-host",
        "sw-updates",
    ] {
        out.push((
            name,
            Target {
                make: &["rust-boundary"],
                ..empty_target()
            },
        ));
    }
    out
}

/// Looks up the target entry for a crate by package name.
pub fn crate_target(name: &str) -> Target {
    all_crate_targets()
        .into_iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
        .unwrap_or_else(empty_target)
}
