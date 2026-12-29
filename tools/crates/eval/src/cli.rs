//! CLI entrypoint and subcommand dispatch for `sw-eval`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Deserialize;
use sw_tools_core::atomic::{ensure_dir, write_atomic};
use sw_tools_core::process::{CommandSpec, run_captured};
use sw_tools_core::time::{monotonic_elapsed, now_utc};

use crate::EvalError;
use crate::agent::{McpClient, McpSurface, SkillsSurface, script_with_cancel};
use crate::cli_support::{clean_command, parse_run_args};
use crate::compare::compare_command;
use crate::daemon::{
    CEILING_LAYER, HARNESS_ENV, SAVED_APPROVALS, Scratch, ScratchRoot, acquire_lock,
};
use crate::export::{HOOK_REPORT_FILE, HttpDaemon, collect, collect_earlier};
use crate::measure::measure;
use crate::record::{
    COLD, HookReport, MODE_MODEL, MODE_SCRIPTED, Pins, Record, TOKENS_NOT_APPLICABLE, Tokens, WARM,
    digest_text, read_records, report, summarise, tokens_of,
};
use crate::rescore_cmd::rescore_command;
use crate::scorecard_cmd::scorecard_command;
use crate::task::{SURFACE_MCP, Task, tasks};

/// Lock filename inside a `sw-eval` state directory.
pub const STATE_LOCK: &str = "forge-eval.lock";

/// Runs the `sw-eval` CLI entrypoint and returns the process exit code.
pub fn run_cli(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, EvalError> {
    run_cli_with_cancel(args, out, err, Arc::new(AtomicBool::new(false)))
}

/// Runs the `sw-eval` CLI entrypoint with a shared cooperative cancellation flag.
pub fn run_cli_with_cancel(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    cancel: Arc<AtomicBool>,
) -> Result<i32, EvalError> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(EvalError::Message(
            "usage: forge-eval run|report|rescore|scorecard|compare|clean".to_owned(),
        ));
    };
    let rest = &args[1..];
    match cmd {
        "run" => run_command(rest, out, err, cancel)?,
        "report" => report_command(rest, out)?,
        "rescore" => rescore_command(rest, out)?,
        "scorecard" => scorecard_command(rest, out)?,
        "compare" => compare_command(rest, out)?,
        "clean" => clean_command(rest, out)?,
        other => {
            return Err(EvalError::Message(format!(
                "forge-eval has no command {other:?}; it has run, report, rescore, scorecard, compare and clean"
            )));
        }
    }
    Ok(0)
}

/// Default directory where evaluation runs are stored.
pub fn default_state() -> PathBuf {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    home.join(".local/state/somewhere/eval")
}

/// Version string stamped into records and rescores.
pub fn version_string() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Finds the newest timestamped run directory under `state`.
pub fn latest_run(state: &Path) -> Result<PathBuf, EvalError> {
    let entries = std::fs::read_dir(state)
        .map_err(|e| EvalError::Message(format!("read {}: {e}", state.display())))?;
    let mut best: Option<(String, u64, PathBuf)> = None;
    for entry in entries {
        let entry = entry.map_err(|e| EvalError::Message(format!("read dir entry: {e}")))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let (stamp, rest) = name
            .split_once('-')
            .map_or((name.as_str(), ""), |(a, b)| (a, b));
        if !is_run_stamp(stamp) {
            continue;
        }
        let suffix = if rest.is_empty() {
            1
        } else {
            let Ok(n) = rest.parse::<u64>() else {
                continue;
            };
            if n < 1 {
                continue;
            }
            n
        };
        let key = (stamp.to_owned(), suffix, path);
        if best
            .as_ref()
            .is_none_or(|b| (key.0.as_str(), key.1) > (b.0.as_str(), b.1))
        {
            best = Some(key);
        }
    }
    best.map(|(_, _, p)| p)
        .ok_or_else(|| EvalError::Message(format!("no runs under {}", state.display())))
}

fn is_run_stamp(stamp: &str) -> bool {
    let b = stamp.as_bytes();
    b.len() == 16
        && b[8] == b'T'
        && b[15] == b'Z'
        && b[..8].iter().all(u8::is_ascii_digit)
        && b[9..15].iter().all(u8::is_ascii_digit)
}

fn new_run_dir(state: &Path) -> Result<PathBuf, EvalError> {
    let stamp = now_utc().strftime("%Y%m%dT%H%M%SZ").to_string();
    for n in 1u64.. {
        let name = if n == 1 {
            stamp.clone()
        } else {
            format!("{stamp}-{n}")
        };
        let dir = state.join(name);
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(EvalError::Message(format!("create {}: {e}", dir.display()))),
        }
    }
    Err(EvalError::Message(
        "exhausted run directory names".to_owned(),
    ))
}

fn report_command(args: &[String], out: &mut dyn Write) -> Result<(), EvalError> {
    let mut recompute = false;
    let mut dirs = Vec::new();
    for arg in args {
        if arg == "--recompute" || arg == "-recompute" {
            recompute = true;
        } else if arg.starts_with('-') && arg != "-" {
            return Err(EvalError::Message(format!("unknown flag {arg}")));
        } else {
            dirs.push(PathBuf::from(arg));
        }
    }
    if dirs.is_empty() {
        dirs.push(latest_run(&default_state())?);
    }
    let mut all = Vec::new();
    for dir in &dirs {
        let (records, run_dirs) = read_records(dir)?;
        if recompute {
            recompute_all(&records, &run_dirs)?;
        }
        all.extend(records);
    }
    if all.is_empty() {
        let joined: Vec<String> = dirs.iter().map(|d| d.display().to_string()).collect();
        return Err(EvalError::Message(format!(
            "no records under {}",
            joined.join(", ")
        )));
    }
    report(out, &summarise(&all))
}

fn recompute_all(records: &[Record], dirs: &[PathBuf]) -> Result<(), EvalError> {
    let (task_list, _) = tasks()?;
    let mut errs = Vec::new();
    for (rec, dir) in records.iter().zip(dirs) {
        let Some(task) = task_list.iter().find(|t| t.name == rec.task) else {
            errs.push(format!(
                "{}: no task {} in this build",
                dir.display(),
                rec.task
            ));
            continue;
        };
        if task.digest != rec.pins.task {
            errs.push(format!(
                "{}: task {} changed since the run ({}, now {})",
                dir.display(),
                rec.task,
                rec.pins.task,
                task.digest
            ));
            continue;
        }
        match measure(dir, task, &rec.principal) {
            Ok(m) if m.equal(&rec.measures) => {}
            Ok(_) => errs.push(format!(
                "{}: the measures computed from its exports differ from the record",
                dir.display()
            )),
            Err(e) => errs.push(format!("{}: {e}", dir.display())),
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(EvalError::Message(errs.join("\n")))
    }
}

fn harness_build(binary: &Path, cancel: &Arc<AtomicBool>) -> Result<String, EvalError> {
    let out = run_captured(
        &CommandSpec::new(binary.to_string_lossy().into_owned())
            .arg("--version")
            .cancel(Arc::clone(cancel)),
    )?;
    if !out.success {
        return Err(EvalError::Message(format!(
            "{} --version: exit {}: {}",
            binary.display(),
            out.code,
            out.stderr_trimmed()
        )));
    }
    #[derive(Deserialize)]
    struct Stamp {
        command: String,
        version: String,
        commit: String,
    }
    let stamp: Stamp = serde_json::from_slice(&out.stdout).map_err(|e| {
        EvalError::Message(format!("{} --version: invalid JSON: {e}", binary.display()))
    })?;
    Ok(format!(
        "{} {} {} (forge-eval {})",
        stamp.command,
        stamp.version,
        stamp.commit,
        version_string()
    ))
}

fn run_command(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    cancel: Arc<AtomicBool>,
) -> Result<(), EvalError> {
    let parsed = parse_run_args(args, default_state())?;
    if parsed.binary.is_empty() {
        return Err(EvalError::Message(format!(
            "name the forged-harness binary with --harness or ${HARNESS_ENV}: make eval-quick builds it"
        )));
    }
    if parsed.all == !parsed.only.is_empty() {
        return Err(EvalError::Message(
            "name the tasks with --task, or run them all with --all".to_owned(),
        ));
    }
    if (parsed.mode == MODE_MODEL) != !parsed.hook.is_empty()
        || (parsed.mode != MODE_MODEL && parsed.mode != MODE_SCRIPTED)
    {
        return Err(EvalError::Message(
            "--mode is scripted, or model with a --hook command".to_owned(),
        ));
    }

    let (mut task_list, dataset) = tasks()?;
    if !parsed.all {
        for name in &parsed.only {
            if !task_list.iter().any(|t| &t.name == name) {
                return Err(EvalError::Message(format!("no task {name}")));
            }
        }
        task_list.retain(|t| parsed.only.contains(&t.name));
    }

    let bin_path = PathBuf::from(&parsed.binary);
    let pins = Pins {
        daemon: harness_build(&bin_path, &cancel)?,
        dataset,
        permissions: digest_text(&format!("{CEILING_LAYER}{SAVED_APPROVALS}")),
        ..Default::default()
    };

    ensure_dir(&parsed.state, 0o700)?;
    let _lock = acquire_lock(&parsed.state.join(STATE_LOCK))?;
    let run_dir = new_run_dir(&parsed.state)?;
    let root = ScratchRoot::new()?;
    let mut records = Vec::new();

    for task in &task_list {
        let surfaces: Vec<&str> = if parsed.surface.is_empty() {
            task.surfaces.iter().map(String::as_str).collect()
        } else {
            vec![parsed.surface.as_str()]
        };
        for surf in surfaces {
            for trial in 1..=parsed.trials {
                if cancel.load(Ordering::Acquire) {
                    return Err(EvalError::Message("cancelled".to_owned()));
                }
                let mut scratch = Scratch::new(&root, &bin_path, &task.world)?;
                scratch.set_cancel(Arc::clone(&cancel));
                let pair = scratch.run_trial(|scratch| {
                    let mut pair_recs = Vec::new();
                    for temp in [COLD, WARM] {
                        if cancel.load(Ordering::Acquire) {
                            return Err(EvalError::Message("cancelled".to_owned()));
                        }
                        if temp == WARM {
                            scratch.reset()?;
                        }
                        scratch.prepare()?;
                        let trial_dir = run_dir
                            .join(&task.name)
                            .join(surf)
                            .join(format!("{temp}-{trial}"));
                        let rec = run_once(
                            scratch,
                            task,
                            surf,
                            &parsed.mode,
                            &parsed.hook,
                            temp,
                            trial,
                            &trial_dir,
                            &pins,
                            parsed.deadline,
                            &cancel,
                        )?;
                        let _ = writeln!(
                            err,
                            "{} {} {} {}: correct {}, {} intents, {} ms",
                            task.name,
                            surf,
                            temp,
                            trial,
                            rec.measures.correct,
                            rec.measures.efficiency.intents,
                            rec.measures.efficiency.latency_ms
                        );
                        pair_recs.push(rec);
                    }
                    Ok(pair_recs)
                })?;
                records.extend(pair);
            }
        }
    }

    if parsed.print_dir {
        writeln!(out, "{}", run_dir.display())
            .map_err(|e| EvalError::Message(format!("write output: {e}")))?;
        return Ok(());
    }
    writeln!(
        out,
        "{} runs recorded under {}\n",
        records.len(),
        run_dir.display()
    )
    .map_err(|e| EvalError::Message(format!("write output: {e}")))?;
    report(out, &summarise(&records))
}

#[allow(clippy::too_many_arguments)]
fn run_once(
    scratch: &mut Scratch,
    task: &Task,
    surface: &str,
    mode: &str,
    hook: &str,
    temperature: &str,
    trial: usize,
    dir: &Path,
    base_pins: &Pins,
    deadline: Duration,
    cancel: &Arc<AtomicBool>,
) -> Result<Record, EvalError> {
    let started = now_utc();
    // Single trial deadline measured from trial start across grant, agent/hook, and settle.
    let trial_started = monotonic_elapsed();
    let suffix = started.as_nanosecond().rem_euclid(1_000_000);
    let id = format!("{}-{surface}-{temperature}-{trial}-{suffix}", task.name);
    let principal = format!("agent:forge-eval/{id}");
    ensure_dir(dir, 0o700)?;

    let mut pins = base_pins.clone();
    pins.task = task.digest.clone();
    pins.protocols = scratch.protocols()?;
    pins.registry_generation = scratch.registry()?;

    let mut rec = Record {
        run: id.clone(),
        task: task.name.clone(),
        workflow: task.workflow.clone(),
        surface: surface.to_owned(),
        mode: mode.to_owned(),
        temperature: temperature.to_owned(),
        trial,
        principal: principal.clone(),
        started,
        pins,
        tokens: Tokens::default(),
        friction: None,
        workspace: None,
        skipped: Vec::new(),
        unsettled: Vec::new(),
        error: String::new(),
        measures: Default::default(),
    };

    let seq = scratch.seq()?;
    let (granted, grant_op) = scratch.grant(&principal)?;
    let mut run_err: Option<EvalError> = None;

    if mode == MODE_SCRIPTED {
        rec.pins.model = "none".to_owned();
        rec.pins.harness = "forge-eval scripted agent".to_owned();
        rec.pins.prompt = "none".to_owned();
        rec.tokens = Tokens {
            status: TOKENS_NOT_APPLICABLE.to_owned(),
            ..Default::default()
        };
        let (skipped, err) = if surface == SURFACE_MCP {
            let mut mcp = McpSurface::new(McpClient {
                socket: scratch.socket.clone(),
                target: "/v1/mcp".to_owned(),
                delegation: granted.clone(),
                timeout: Duration::from_secs(30),
            })
            .with_cancel(cancel.as_ref());
            script_with_cancel(&mut mcp, &task.agent, &id, Some(cancel.as_ref()))?
        } else {
            let mut skills = SkillsSurface::new(&scratch.hook_home, &granted);
            skills.set_cancel(Arc::clone(cancel));
            script_with_cancel(&mut skills, &task.agent, &id, Some(cancel.as_ref()))?
        };
        rec.skipped = skipped;
        run_err = err;
    } else {
        rec.pins.model = "unavailable".to_owned();
        rec.pins.harness = "unavailable".to_owned();
        rec.pins.prompt = digest_text(&task.objective);
        let report_path = dir.join(HOOK_REPORT_FILE);
        let spec = CommandSpec::new("sh")
            .args(["-c", hook])
            .env("SOMEWHERE_EVAL_OBJECTIVE", &task.objective)
            .env("SOMEWHERE_EVAL_SURFACE", surface)
            .env("SOMEWHERE_EVAL_SOCKET", scratch.socket.as_os_str())
            .env("SOMEWHERE_EVAL_HOME", scratch.hook_home.as_os_str())
            .env("SOMEWHERE_EVAL_DELEGATION", &granted)
            .env("SOMEWHERE_EVAL_REPORT", report_path.as_os_str())
            .cancel(Arc::clone(cancel));
        let output = run_captured(&spec)?;
        let mut combined = output.stdout;
        combined.extend_from_slice(&output.stderr);
        write_atomic(&dir.join("hook-output.txt"), &combined, 0o600, 0o700)?;
        if !output.success {
            run_err = Some(EvalError::Message(format!(
                "hook exited with {}",
                output.code
            )));
        }
        let hook_report = if report_path.exists() {
            let raw = std::fs::read(&report_path)
                .map_err(|e| EvalError::Message(format!("read hook report: {e}")))?;
            let mut parsed: HookReport = serde_json::from_slice(&raw)
                .map_err(|e| EvalError::Message(format!("the hook's report: {e}")))?;
            if let Some(ws) = &mut parsed.workspace {
                ws.derive();
            }
            rec.pins.model = parsed.model.clone();
            rec.pins.harness = parsed.harness.clone();
            if !parsed.prompt_digest.is_empty() {
                rec.pins.prompt = parsed.prompt_digest.clone();
            }
            rec.friction = parsed.friction.clone();
            rec.workspace = parsed.workspace.clone();
            Some(parsed)
        } else {
            None
        };
        rec.tokens = tokens_of(hook_report.as_ref());
    }

    if let Some(e) = run_err {
        rec.error = e.to_string();
    }
    scratch.supervisor_err()?;

    let roots = scratch.roots(&principal, seq)?;
    rec.unsettled = scratch.settled(&roots, trial_started, deadline)?;
    collect(&HttpDaemon::new(&scratch.socket), &roots, dir)?;
    collect_earlier(&scratch.earlier, dir)?;
    scratch.earlier.push(dir.to_path_buf());

    let instructions_len = if rec.friction.is_some() && surface == SURFACE_MCP {
        let client = McpClient {
            socket: scratch.socket.clone(),
            target: "/v1/mcp".to_owned(),
            delegation: String::new(),
            timeout: Duration::from_secs(10),
        };
        i64::try_from(client.instructions()?.len()).unwrap_or(i64::MAX)
    } else {
        0
    };
    rec.score(dir, task, instructions_len)?;
    scratch.revoke(&grant_op)?;
    rec.write(dir)?;
    Ok(rec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_run_picks_newest_timestamp_and_suffix() {
        let tmp = tempfile::tempdir().expect("tempdir");
        for name in [
            "20261101T100000Z",
            "20261102T100000Z",
            "20261102T100000Z-2",
            "validate-standalone",
        ] {
            std::fs::create_dir(tmp.path().join(name)).expect("mkdir");
        }
        let latest = latest_run(tmp.path()).expect("latest");
        assert_eq!(
            latest.file_name().and_then(|n| n.to_str()),
            Some("20261102T100000Z-2")
        );
    }

    #[test]
    fn rescore_command_scores_fixture_without_mutating_record() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../internal/eval/testdata/baseline/20261129T172631Z/machine-delete-named/mcp/warm-1");
        let run_dir = tmp
            .path()
            .join("20261108T000000Z/machine-delete-named/mcp/warm-1");
        copy_dir_recursive(&fixture, &run_dir);
        let before = std::fs::read(run_dir.join("record.json")).expect("record before");

        let mut out = Vec::new();
        let state = tmp.path().to_string_lossy().into_owned();
        rescore_command(&["--state".to_owned(), state], &mut out).expect("rescore");

        let after = std::fs::read(run_dir.join("record.json")).expect("record after");
        assert_eq!(before, after, "rescore must never modify record.json");
        assert!(run_dir.join("rescored.json").exists());
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("1 runs rescored"));
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        std::fs::create_dir_all(dst).expect("mkdir");
        for entry in std::fs::read_dir(src).expect("read_dir") {
            let entry = entry.expect("entry");
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if from.is_dir() {
                copy_dir_recursive(&from, &to);
            } else {
                std::fs::copy(&from, &to).expect("copy");
            }
        }
    }
}
