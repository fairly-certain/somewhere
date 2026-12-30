//! Change-aware check-tier planner and runner (`sw-checks`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod choose;
mod choose_go;
mod choose_rust;
mod choose_scorecard;
mod choose_targeted;
mod choose_ts;
pub mod ci;
mod classify;
pub mod cli;
pub mod collect;
pub mod exec;
pub mod gotimes;
pub mod linker;
pub mod metadata;
pub mod metadata_cache;
pub mod narrow;
mod rules;
pub mod suites;
pub mod targets;
mod targets_core;
pub mod tier;
pub mod toolcache;
pub mod trace;
pub mod wrapper;

use std::io::{Read, Write};

pub use crate::choose::choose;
pub use crate::ci::{CIScope, MAC_CRATES, choose_ci};
pub use crate::cli::{
    host_goos, print_plan, ratchet_preflight, run_cli_with_cancel, write_outputs,
};
pub use crate::exec::{
    ExecOutcome, MAX_STEP_CONCURRENCY, StepStatus, StreamStepFn, execute, execute_streaming,
    run_step_command, run_step_command_streaming,
};
pub use crate::gotimes::{
    FULL_IMPORTERS_ENV, GoTime, GoTimesTable, IMPORTER_BUDGET_SECONDS, REMEASURE_SECONDS, go_times,
    measure_go_times, slow_packages,
};
pub use crate::linker::{
    CARGO_CONFIG, DIST_CONFIG, MOLD_FLAG, MOLD_INSTALL, linker_preflight, linker_preflight_with_env,
};
pub use crate::metadata::{parse_metadata, parse_metadata_with_target};
pub use crate::narrow::{
    DepInfo, GATE_ROOTS, LockChange, LockDep, SWEEP_CRATE, SWEEP_CRATES, diff_lock, lock_key,
    parse_resolve, tests_changed, unit_name, with_dev,
};
pub use crate::suites::{
    FORGED_RUST_RUNS, KILL_GATE, MAC_GATE, TestRun, gate_runs, live_runs, runs_tests_of,
};
pub use crate::targets::{
    ALL, BUNDLE_MATRIX_CRATES, FIXTURES, KILL_SCENARIOS, MODELS_RULE, REGISTERS, RULES, Rule,
    SURFACE_API_CRATES, TYPESCRIPT_RULE, Target, WIRING_CRATES, all_crate_targets, crate_target,
    rule_for,
};
pub use crate::tier::{
    AST_GREP_CACHE, Crate, GO_COMPILE_DIR, GO_MODULES, GoModule, Group, Inputs, PHASES, Package,
    Plan, RUNTIME_MODULE, SCORECARD_CHAIN, SCORECARD_FILE, SWEEP_CHAIN, SWEEP_REPORTS, Step,
    TestTarget, Tier, Tools, WORKSPACE_FILES, affected_go_modules, direct_go_modules, needs_crates,
    needs_packages, plan_needs_rust_preflight, rust_test_command, short_path,
};
pub use crate::trace::{TRACE_ENV, Tracer};
pub use crate::wrapper::{WRAPPER_RECOVERY, cargo_home, wrapper_preflight};

/// Error returned by `sw-checks` operations.
#[derive(Debug, thiserror::Error)]
pub enum ChecksError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// Wrapper around scorecard ratchet errors.
    #[error(transparent)]
    Scorecard(#[from] sw_scorecard::ScorecardError),
    /// Plan or step execution error.
    #[error("{0}")]
    Message(String),
}

/// Runs the `sw-checks` CLI entrypoint.
pub fn run_cli(
    args: &[String],
    stdin: &mut dyn Read,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, ChecksError> {
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let res = cli::run_cli(args, stdin, &mut out_buf, &mut err_buf);
    if !out_buf.is_empty() {
        let _ = out.write_all(&out_buf);
    }
    if !err_buf.is_empty() {
        let _ = err.write_all(&err_buf);
    }
    res
}
