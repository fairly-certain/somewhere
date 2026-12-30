//! CLI entrypoint, flag parsing, plan printing, `--outputs`, `go-test-times`, and ratchet preflight.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use sw_scorecard::{SKIP_RATCHET_ENV, check_working_tree_ratchet};
use sw_tools_core::atomic::{append_line, write_atomic};
use sw_tools_core::process::{CommandSpec, look_path, run_captured};
use sw_tools_core::time::monotonic_elapsed;

use crate::ChecksError;
use crate::choose::choose;
use crate::ci::{CIScope, choose_ci};
use crate::collect::{collect, output, resolve_tools};
use crate::exec::{execute_streaming, run_step_command_streaming};
use crate::gotimes::{FULL_IMPORTERS_ENV, GoTimesTable, go_times, measure_go_times, slow_packages};
use crate::linker::linker_preflight;
use crate::tier::{Inputs, Plan, Tier, plan_needs_rust_preflight};
use crate::trace::{TRACE_ENV, Tracer};
use crate::wrapper::{cargo_home, wrapper_preflight};

const USAGE: &str = "usage: sw-checks check|smoke|targeted [--base REF] [--plan [--outputs FILE]] [--golangci-lint VERSION] [--typos VERSION] [--ast-grep VERSION], or sw-checks go-test-times --commit C --load L --out FILE RUN.json [RUN.json]";

#[derive(Debug, Default)]
struct CheckFlags {
    base: String,
    plan_only: bool,
    outputs: String,
    golangci_lint: String,
    typos: String,
    ast_grep: String,
}

#[derive(Debug, Default)]
struct GoTestTimesFlags {
    slow: f64,
    commit: String,
    load: String,
    out_file: String,
    files: Vec<String>,
}

/// Maps Rust's `std::env::consts::OS` value to Go's `runtime.GOOS` identifier.
pub fn host_goos(os: &str) -> &str {
    if os == "macos" { "darwin" } else { os }
}

/// Runs the `sw-checks` CLI entrypoint.
pub fn run_cli(
    args: &[String],
    stdin: &mut dyn Read,
    out: &mut (dyn Write + Send),
    err: &mut (dyn Write + Send),
) -> Result<i32, ChecksError> {
    let cancel = Arc::new(AtomicBool::new(false));
    run_cli_with_cancel(args, stdin, out, err, cancel)
}

/// Runs the `sw-checks` CLI with an externally controlled cancellation flag.
pub fn run_cli_with_cancel(
    args: &[String],
    stdin: &mut dyn Read,
    out: &mut (dyn Write + Send),
    err: &mut (dyn Write + Send),
    cancel: Arc<AtomicBool>,
) -> Result<i32, ChecksError> {
    if args.first().map(String::as_str) == Some("go-test-times") {
        go_test_times(&args[1..], stdin, out)?;
        return Ok(0);
    }
    let Some(tier) = args.first().and_then(|s| Tier::parse(s)) else {
        return Err(ChecksError::Message(USAGE.to_owned()));
    };
    let flags = parse_check_flags(&args[1..])?;
    if !flags.outputs.is_empty() && !flags.plan_only {
        return Err(ChecksError::Message("--outputs needs --plan".to_owned()));
    }
    let trace_on = std::env::var(TRACE_ENV).as_deref() == Ok("1");
    let tracer = Tracer::new(trace_on, err);
    let began = monotonic_elapsed();

    let root_str = output(
        Path::new(""),
        "git",
        &["rev-parse", "--show-toplevel"],
        &tracer,
    )?;
    let root = Path::new(&root_str);

    let phase = monotonic_elapsed();
    let collected = collect(root, &flags.base, tier, flags.plan_only, &tracer)?;
    tracer.since("plan: read the change, the crates and the packages", phase);

    let phase = monotonic_elapsed();
    let tools = resolve_tools(root, flags.golangci_lint, flags.typos, flags.ast_grep)?;
    let times = go_times()?;
    let full_importers = std::env::var(FULL_IMPORTERS_ENV).as_deref() == Ok("1");
    let cargo_target_dir = std::env::var("CARGO_TARGET_DIR")
        .unwrap_or_default()
        .trim()
        .to_owned();

    let exists_fn = |rel: &str| root.join(rel).is_file();
    let read_dir_fn = |rel: &str| -> Option<Vec<String>> {
        let entries = std::fs::read_dir(root.join(rel)).ok()?;
        let mut names = Vec::new();
        for entry in entries.flatten() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        Some(names)
    };
    let inputs = Inputs {
        base: collected.base_label,
        changed: collected.changed,
        exists: Some(&exists_fn),
        read_dir: Some(&read_dir_fn),
        cargo_target_dir,
        crates: collected.crates,
        packages: collected.packages,
        goos: host_goos(std::env::consts::OS).to_owned(),
        tools,
        go_times: times,
        full_importers,
        dep_info: collected.dep_info,
        lock: collected.lock,
        lock_why: collected.lock_why,
    };

    let plan = choose(tier, &inputs);
    print_plan(out, &plan)?;
    tracer.since(
        "plan: the pins, the Go times, the choice and its lines",
        phase,
    );

    if flags.plan_only {
        if !flags.outputs.is_empty() {
            write_outputs(Path::new(&flags.outputs), &choose_ci(&inputs), out)?;
        }
        tracer.since("forge-checks in all, from its start", began);
        return Ok(0);
    }

    if collected.ratchet_ran {
        if !collected.ratchet_output.is_empty() {
            out.write_all(&collected.ratchet_output)
                .map_err(|e| ChecksError::Message(e.to_string()))?;
        }
        if let Some(msg) = collected.ratchet_err {
            return Err(ChecksError::Message(msg));
        }
    } else {
        ratchet_preflight(
            tier,
            flags.plan_only,
            root,
            &collected.merge_base,
            out,
            &tracer,
        )?;
    }

    if plan_needs_rust_preflight(&plan.steps) {
        let phase = monotonic_elapsed();
        linker_preflight(
            root,
            host_goos(std::env::consts::OS),
            std::env::consts::ARCH,
            &look_path,
        )?;
        tracer.since("preflight: the linker", phase);

        let phase = monotonic_elapsed();
        let ch = cargo_home(&|k| std::env::var(k).ok());
        wrapper_preflight(&ch, &|k| std::env::var(k).ok(), &|name, cmd_args| {
            let spec = CommandSpec::new(name)
                .args(cmd_args.iter().copied())
                .cwd(root)
                .timeout(std::time::Duration::from_secs(5));
            let res = run_captured(&spec).map_err(|e| e.to_string())?;
            if res.success {
                Ok(())
            } else {
                Err(format!(
                    "exit status {}: {}",
                    res.code,
                    res.stderr_trimmed()
                ))
            }
        })?;
        tracer.since("preflight: the rustc wrapper", phase);
    }

    let phase = monotonic_elapsed();
    let step_fn =
        |flag: &Arc<AtomicBool>, step: &crate::tier::Step, on_chunk: &(dyn Fn(&[u8]) + Sync)| {
            run_step_command_streaming(root, &tracer, flag, step, on_chunk)
        };
    let outcome = execute_streaming(tier, &plan.steps, out, cancel, &step_fn);
    tracer.since("steps, in all", phase);
    tracer.since("forge-checks in all, from its start", began);
    if !outcome.passed {
        if outcome.interrupted {
            return Err(ChecksError::Message(format!(
                "{} interrupted",
                tier.as_str()
            )));
        }
        return Err(ChecksError::Message(format!("{} failed", tier.as_str())));
    }
    Ok(0)
}

/// Prints the plan explanation, indexed steps, and owner-approved live gate suggestions.
pub fn print_plan(out: &mut dyn Write, plan: &Plan) -> Result<(), ChecksError> {
    for line in &plan.said {
        writeln!(out, "{}: {line}", plan.tier.as_str())
            .map_err(|e| ChecksError::Message(e.to_string()))?;
    }
    let total = plan.steps.len();
    for (i, step) in plan.steps.iter().enumerate() {
        writeln!(
            out,
            "{}: [{}/{total}] {} {}: {}: {}",
            plan.tier.as_str(),
            i + 1,
            step.group.as_str(),
            step.kind(),
            step.why,
            step.command(),
        )
        .map_err(|e| ChecksError::Message(e.to_string()))?;
    }
    for line in &plan.suggest {
        writeln!(
            out,
            "{}: for the owner to approve, not run: {line}",
            plan.tier.as_str()
        )
        .map_err(|e| ChecksError::Message(e.to_string()))?;
    }
    Ok(())
}

/// Appends GitHub Actions step outputs (`code=` and `mac=`) to `file` and prints reasons on `out`.
pub fn write_outputs(file: &Path, scope: &CIScope, out: &mut dyn Write) -> Result<(), ChecksError> {
    for line in &scope.why {
        writeln!(out, "ci: {line}").map_err(|e| ChecksError::Message(e.to_string()))?;
    }
    let payload = format!("code={}\nmac={}\n", scope.code, scope.mac);
    append_line(file, payload.as_bytes(), 0o600, 0o755)?;
    Ok(())
}

/// Runs the working-tree static-debt ratchet preflight for `smoke` and `targeted`.
pub fn ratchet_preflight(
    tier: Tier,
    plan_only: bool,
    root: &Path,
    merge_base: &str,
    out: &mut dyn Write,
    tracer: &Tracer<'_>,
) -> Result<(), ChecksError> {
    if plan_only || merge_base.is_empty() || !matches!(tier, Tier::Smoke | Tier::Targeted) {
        return Ok(());
    }
    if std::env::var(SKIP_RATCHET_ENV).as_deref() == Ok("1") {
        return Ok(());
    }
    let phase = monotonic_elapsed();
    check_working_tree_ratchet(root, merge_base, out)?;
    tracer.since("preflight: static-debt ratchet", phase);
    Ok(())
}

fn go_test_times(
    args: &[String],
    stdin: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<(), ChecksError> {
    let flags = parse_go_test_times_flags(args)?;
    if flags.slow > 0.0 {
        let pkgs = slow_packages(stdin, flags.slow)?;
        writeln!(out, "{}", pkgs.join(" ")).map_err(|e| ChecksError::Message(e.to_string()))?;
        return Ok(());
    }
    if flags.commit.is_empty() || flags.out_file.is_empty() || flags.files.is_empty() {
        return Err(ChecksError::Message(
            "go-test-times needs --commit, --out and one or more go test -json files".to_owned(),
        ));
    }
    let mut buffers = Vec::with_capacity(flags.files.len());
    for file in &flags.files {
        let data =
            std::fs::read(file).map_err(|e| ChecksError::Message(format!("read {file}: {e}")))?;
        buffers.push(data);
    }
    let mut slices: Vec<&[u8]> = buffers.iter().map(Vec::as_slice).collect();
    let mut readers: Vec<&mut dyn Read> = slices.iter_mut().map(|s| s as &mut dyn Read).collect();
    let times = measure_go_times(&flags.commit, &mut readers)?;
    if times.is_empty() {
        return Err(ChecksError::Message(
            "go-test-times: the input names no package's time".to_owned(),
        ));
    }
    let table = GoTimesTable {
        commit: flags.commit.clone(),
        load: flags.load.clone(),
        packages: times.clone(),
    };
    let mut data = serde_json::to_vec_pretty(&table)
        .map_err(|e| ChecksError::Message(format!("encode go times: {e}")))?;
    data.push(b'\n');
    write_atomic(Path::new(&flags.out_file), &data, 0o644, 0o755)?;
    writeln!(
        out,
        "go-test-times: {} packages measured at {}, load {}, written to {}",
        times.len(),
        flags.commit,
        flags.load,
        flags.out_file
    )
    .map_err(|e| ChecksError::Message(e.to_string()))?;
    Ok(())
}

fn parse_check_flags(args: &[String]) -> Result<CheckFlags, ChecksError> {
    let mut flags = CheckFlags::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        let stripped = arg.strip_prefix("--").unwrap_or_else(|| &arg[1..]);
        let (name, inline) = match stripped.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (stripped, None),
        };
        let next_val = |idx: &mut usize| -> Result<String, ChecksError> {
            if let Some(v) = inline {
                Ok(v.to_owned())
            } else if *idx + 1 < args.len() {
                *idx += 1;
                Ok(args[*idx].clone())
            } else {
                Err(ChecksError::Message(format!(
                    "flag needs an argument: -{name}"
                )))
            }
        };
        match name {
            "base" => flags.base = next_val(&mut i)?,
            "plan" => {
                flags.plan_only = match inline {
                    None => true,
                    Some(v) => parse_bool(name, v)?,
                };
            }
            "outputs" => flags.outputs = next_val(&mut i)?,
            "golangci-lint" => flags.golangci_lint = next_val(&mut i)?,
            "typos" => flags.typos = next_val(&mut i)?,
            "ast-grep" => flags.ast_grep = next_val(&mut i)?,
            other => {
                return Err(ChecksError::Message(format!(
                    "flag provided but not defined: -{other}"
                )));
            }
        }
        i += 1;
    }
    Ok(flags)
}

fn parse_go_test_times_flags(args: &[String]) -> Result<GoTestTimesFlags, ChecksError> {
    let mut flags = GoTestTimesFlags::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            flags.files.extend(args[i + 1..].iter().cloned());
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            flags.files.extend(args[i..].iter().cloned());
            break;
        }
        let stripped = arg.strip_prefix("--").unwrap_or_else(|| &arg[1..]);
        let (name, inline) = match stripped.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (stripped, None),
        };
        let next_val = |idx: &mut usize| -> Result<String, ChecksError> {
            if let Some(v) = inline {
                Ok(v.to_owned())
            } else if *idx + 1 < args.len() {
                *idx += 1;
                Ok(args[*idx].clone())
            } else {
                Err(ChecksError::Message(format!(
                    "flag needs an argument: -{name}"
                )))
            }
        };
        match name {
            "slow" => {
                let raw = next_val(&mut i)?;
                flags.slow = raw.parse::<f64>().map_err(|_| {
                    ChecksError::Message(format!("invalid value {raw:?} for flag -slow"))
                })?;
            }
            "commit" => flags.commit = next_val(&mut i)?,
            "load" => flags.load = next_val(&mut i)?,
            "out" => flags.out_file = next_val(&mut i)?,
            other => {
                return Err(ChecksError::Message(format!(
                    "flag provided but not defined: -{other}"
                )));
            }
        }
        i += 1;
    }
    Ok(flags)
}

fn parse_bool(name: &str, raw: &str) -> Result<bool, ChecksError> {
    match raw {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        _ => Err(ChecksError::Message(format!(
            "invalid boolean value {raw:?} for -{name}"
        ))),
    }
}
