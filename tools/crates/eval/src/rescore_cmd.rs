//! `sw-eval rescore` command: re-scores stored runs without mutating `record.json`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use sw_tools_core::time::now_utc;

use crate::EvalError;
use crate::cli::{STATE_LOCK, version_string};
use crate::daemon::acquire_lock;
use crate::export::HOOK_REPORT_FILE;
use crate::record::{HookReport, Record, Rescored, read_records, report, summarise};
use crate::task::{load_dir, tasks};

/// Runs `sw-eval rescore --state <dir> [--tasks <dir>]`.
pub fn rescore_command(args: &[String], out: &mut dyn Write) -> Result<(), EvalError> {
    let mut state = String::new();
    let mut from_tasks = String::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, EvalError> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| EvalError::Message(format!("{flag} requires a value")))
        };
        if arg == "--state" || arg == "-state" {
            state = next_val(&mut i, arg)?;
        } else if let Some(v) = arg
            .strip_prefix("--state=")
            .or_else(|| arg.strip_prefix("-state="))
        {
            state = v.to_owned();
        } else if arg == "--tasks" || arg == "-tasks" {
            from_tasks = next_val(&mut i, arg)?;
        } else if let Some(v) = arg
            .strip_prefix("--tasks=")
            .or_else(|| arg.strip_prefix("-tasks="))
        {
            from_tasks = v.to_owned();
        } else {
            return Err(EvalError::Message(
                "usage: forge-eval rescore --state <dir> [--tasks <dir>]".to_owned(),
            ));
        }
        i += 1;
    }
    if state.is_empty() {
        return Err(EvalError::Message(
            "usage: forge-eval rescore --state <dir> [--tasks <dir>]".to_owned(),
        ));
    }

    let state_path = Path::new(&state);
    let (task_list, dataset) = if from_tasks.is_empty() {
        tasks()?
    } else {
        load_dir(Path::new(&from_tasks))?
    };

    let _guard = acquire_lock(&state_path.join(STATE_LOCK)).map_err(|e| {
        EvalError::Message(format!(
            "a forge-eval run is recording into {state}; rescore it when the run ends: {e}"
        ))
    })?;

    let (mut records, dirs) = read_records(state_path)?;
    if records.is_empty() {
        return Err(EvalError::Message(format!("no records under {state}")));
    }
    let before = records.clone();
    let now = now_utc();
    let oracle = version_string();
    let mut errs = Vec::new();

    for (idx, rec) in records.iter_mut().enumerate() {
        let dir = &dirs[idx];
        let Some(task) = task_list.iter().find(|t| t.name == rec.task) else {
            errs.push(format!("{}: no task {}", dir.display(), rec.task));
            continue;
        };
        let res = rescore_friction(rec, dir).and_then(|instructions| {
            rec.score(dir, task, instructions)?;
            Rescored {
                rescored: now,
                oracle: oracle.clone(),
                dataset: dataset.clone(),
                task: task.digest.clone(),
                friction: rec.friction.clone(),
                measures: rec.measures.clone(),
            }
            .write(dir)
        });
        if let Err(e) = res {
            *rec = before[idx].clone();
            errs.push(format!("{}: {e}", dir.display()));
        }
    }

    let ok_count = records.len().saturating_sub(errs.len());
    writeln!(out, "{ok_count} runs rescored under {state}\n")
        .map_err(|e| EvalError::Message(format!("write output: {e}")))?;
    report(out, &summarise(&records))?;
    writeln!(out).map_err(|e| EvalError::Message(format!("write output: {e}")))?;
    compare_by_model(out, &before, &records)?;

    if errs.is_empty() {
        Ok(())
    } else {
        Err(EvalError::Message(errs.join("\n")))
    }
}

fn rescore_friction(r: &mut Record, dir: &Path) -> Result<i64, EvalError> {
    let Some(existing) = &r.friction else {
        return Ok(0);
    };
    let instructions = existing
        .context_before_first_call
        .as_ref()
        .map_or(0, |c| c.instructions);
    let report_path = dir.join(HOOK_REPORT_FILE);
    let bytes = match std::fs::read(&report_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(instructions),
        Err(e) => {
            return Err(EvalError::Message(format!(
                "read {}: {e}",
                report_path.display()
            )));
        }
    };
    let hook: HookReport = serde_json::from_slice(&bytes)
        .map_err(|e| EvalError::Message(format!("{HOOK_REPORT_FILE}: {e}")))?;
    if let Some(friction) = hook.friction {
        r.friction = Some(friction);
    }
    Ok(instructions)
}

fn compare_by_model(
    w: &mut dyn Write,
    before: &[Record],
    after: &[Record],
) -> Result<(), EvalError> {
    let mut models: BTreeMap<&str, [usize; 5]> = BTreeMap::new();
    for (b, a) in before.iter().zip(after) {
        let entry = models.entry(b.pins.model.as_str()).or_insert([0; 5]);
        entry[0] += 1;
        entry[1] += usize::from(b.measures.correct);
        entry[2] += usize::from(b.measures.quality);
        entry[3] += usize::from(a.measures.correct);
        entry[4] += usize::from(a.measures.quality);
    }
    for (model, c) in models {
        writeln!(
            w,
            "{model}: correct {}/{} -> {}/{}, quality {}/{} -> {}/{}",
            c[1], c[0], c[3], c[0], c[2], c[0], c[4], c[0]
        )
        .map_err(|e| EvalError::Message(format!("write output: {e}")))?;
    }
    Ok(())
}
