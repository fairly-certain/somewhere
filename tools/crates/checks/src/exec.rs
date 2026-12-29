//! Parallel step executor using `std::thread::scope` and process-group cancellation.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use sw_tools_core::process::{CommandSpec, run_streaming};
use sw_tools_core::time::monotonic_elapsed;

use crate::tier::{Group, PHASES, Step, Tier};
use crate::toolcache::resolve_cached_tool_args;
use crate::trace::Tracer;

/// Maximum concurrent steps inside one concurrent batch.
pub const MAX_STEP_CONCURRENCY: usize = 4;
/// Grace window between SIGTERM and SIGKILL when terminating a step's process group.
pub const STEP_KILL_GRACE: Duration = Duration::from_secs(2);
const SEM_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Outcome of a single step execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    /// Never started (blocked by an earlier critical failure or interrupt).
    NotRun,
    /// Exited with status 0.
    Passed,
    /// Exited with non-zero status or spawn error.
    Failed,
    /// Skipped because an earlier step in its chain failed or was skipped.
    Skipped,
    /// Stopped while running due to a critical failure or interrupt.
    Stopped,
}

/// Summary outcome of executing a check plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecOutcome {
    /// True when every step passed.
    pub passed: bool,
    /// True when a critical step failed and stopped the remaining steps.
    pub critical_failed: bool,
    /// True when external cancellation interrupted the run before any critical failure.
    pub interrupted: bool,
}

/// Function executing a single step with output directed to `out`.
pub type StepFn<'a> =
    &'a (dyn Fn(&Arc<AtomicBool>, &Step, &mut dyn Write) -> Result<(), String> + Sync);

/// Function executing a single step that streams output chunks to `on_chunk`.
pub type StreamStepFn<'a> =
    &'a (dyn Fn(&Arc<AtomicBool>, &Step, &(dyn Fn(&[u8]) + Sync)) -> Result<(), String> + Sync);

struct ExecState<'a> {
    tier: Tier,
    steps: &'a [Step],
    run: StreamStepFn<'a>,
    cancel: Arc<AtomicBool>,
    inner: Mutex<ExecInner<'a>>,
    sem_lock: Mutex<usize>,
    sem_cv: Condvar,
}

struct ExecInner<'a> {
    out: &'a mut (dyn Write + Send),
    status: Vec<StepStatus>,
    errs: Vec<String>,
    broken: BTreeSet<String>,
    critical: Option<usize>,
    active: usize,
}

impl ExecState<'_> {
    fn acquire_slot(&self) -> bool {
        let mut guard = match self.sem_lock.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        while *guard >= MAX_STEP_CONCURRENCY {
            if self.cancel.load(Ordering::Acquire) {
                return false;
            }
            guard = match self.sem_cv.wait_timeout(guard, SEM_POLL_INTERVAL) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
        }
        if self.cancel.load(Ordering::Acquire) {
            return false;
        }
        *guard += 1;
        true
    }

    fn release_slot(&self) {
        let mut guard = match self.sem_lock.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *guard = guard.saturating_sub(1);
        self.sem_cv.notify_all();
    }

    fn wake_waiters(&self) {
        self.sem_cv.notify_all();
    }
}

struct CallbackWriter<'a>(&'a (dyn Fn(&[u8]) + Sync));

impl Write for CallbackWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (self.0)(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs `steps` by phase and group, returning `true` when every step passed.
pub fn execute(
    tier: Tier,
    steps: &[Step],
    out: &mut (dyn Write + Send),
    cancel: Arc<AtomicBool>,
    run: StepFn<'_>,
) -> bool {
    let adapter = |flag: &Arc<AtomicBool>,
                   step: &Step,
                   on_chunk: &(dyn Fn(&[u8]) + Sync)|
     -> Result<(), String> {
        let mut writer = CallbackWriter(on_chunk);
        run(flag, step, &mut writer)
    };
    execute_streaming(tier, steps, out, cancel, &adapter).passed
}

/// Runs `steps` by phase and group with chunk-level live streaming, sharing `cancel` directly
/// with every step runner and returning the structured outcome.
pub fn execute_streaming(
    tier: Tier,
    steps: &[Step],
    out: &mut (dyn Write + Send),
    cancel: Arc<AtomicBool>,
    run: StreamStepFn<'_>,
) -> ExecOutcome {
    let state = ExecState {
        tier,
        steps,
        run,
        cancel,
        inner: Mutex::new(ExecInner {
            out,
            status: vec![StepStatus::NotRun; steps.len()],
            errs: vec![String::new(); steps.len()],
            broken: BTreeSet::new(),
            critical: None,
            active: 0,
        }),
        sem_lock: Mutex::new(0),
        sem_cv: Condvar::new(),
    };
    let start = monotonic_elapsed();
    for phase in PHASES {
        if state.cancel.load(Ordering::Acquire) {
            state.wake_waiters();
        }
        {
            let mut inner = lock_inner(&state.inner);
            inner.active = phase.len();
        }
        std::thread::scope(|scope| {
            for group in *phase {
                let st = &state;
                let g = *group;
                scope.spawn(move || run_group(st, g));
            }
        });
    }
    let took = monotonic_elapsed().saturating_sub(start);
    summarize(&state, took)
}

fn lock_inner<'a, 'b>(m: &'a Mutex<ExecInner<'b>>) -> std::sync::MutexGuard<'a, ExecInner<'b>> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

fn run_group(state: &ExecState<'_>, group: Group) {
    let indices: Vec<usize> = state
        .steps
        .iter()
        .enumerate()
        .filter_map(|(i, s)| (s.group == group).then_some(i))
        .collect();
    let mut pos = 0;
    while pos < indices.len() {
        let idx = indices[pos];
        if !state.steps[idx].concurrent {
            run_step(state, idx, true);
            pos += 1;
            continue;
        }
        let crit = state.steps[idx].critical;
        let mut end = pos + 1;
        while end < indices.len() {
            let next = &state.steps[indices[end]];
            if !next.concurrent {
                break;
            }
            if group != Group::First && next.critical != crit {
                break;
            }
            end += 1;
        }
        run_batch(state, &indices[pos..end]);
        pos = end;
    }
    let mut inner = lock_inner(&state.inner);
    inner.active = inner.active.saturating_sub(1);
}

fn run_batch(state: &ExecState<'_>, batch: &[usize]) {
    let mut units: Vec<Vec<usize>> = Vec::new();
    let mut chain_unit: BTreeMap<&str, usize> = BTreeMap::new();
    for &idx in batch {
        let chain = state.steps[idx].chain.as_str();
        if chain.is_empty() {
            units.push(vec![idx]);
        } else if let Some(&pos) = chain_unit.get(chain) {
            units[pos].push(idx);
        } else {
            chain_unit.insert(chain, units.len());
            units.push(vec![idx]);
        }
    }
    if units.len() == 1 {
        for &idx in &units[0] {
            run_step(state, idx, true);
        }
        return;
    }
    std::thread::scope(|scope| {
        for unit in &units {
            let st = state;
            scope.spawn(move || {
                for &idx in unit {
                    if st.cancel.load(Ordering::Acquire) {
                        return;
                    }
                    if !st.acquire_slot() {
                        return;
                    }
                    run_step(st, idx, false);
                    st.release_slot();
                }
            });
        }
    });
}

fn run_step(state: &ExecState<'_>, i: usize, allow_live: bool) {
    let step = &state.steps[i];
    let live = {
        let mut inner = lock_inner(&state.inner);
        if state.cancel.load(Ordering::Acquire) {
            return;
        }
        if !step.chain.is_empty() && inner.broken.contains(&step.chain) {
            inner.status[i] = StepStatus::Skipped;
            return;
        }
        let is_live = allow_live && inner.active == 1;
        if is_live {
            let _ = writeln!(
                inner.out,
                "{}: {} {}",
                state.tier.as_str(),
                label(state.steps, i),
                step.command()
            );
        }
        is_live
    };

    let began = monotonic_elapsed();
    let mut buffer = Vec::new();
    let stream_last = AtomicU8::new(0);
    let res = if live {
        let on_chunk = |chunk: &[u8]| {
            if let Some(&b) = chunk.last() {
                stream_last.store(b, Ordering::Release);
            }
            let mut inner = lock_inner(&state.inner);
            let _ = inner.out.write_all(chunk);
        };
        (state.run)(&state.cancel, step, &on_chunk)
    } else {
        let buf = Mutex::new(Vec::new());
        let on_chunk = |chunk: &[u8]| {
            let mut guard = match buf.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.extend_from_slice(chunk);
        };
        let r = (state.run)(&state.cancel, step, &on_chunk);
        buffer = match buf.into_inner() {
            Ok(b) => b,
            Err(p) => p.into_inner(),
        };
        r
    };
    let took = monotonic_elapsed().saturating_sub(began);

    let mut inner = lock_inner(&state.inner);
    let mut note = String::new();
    let cancelled = state.cancel.load(Ordering::Acquire);
    let status = match res {
        Ok(()) => StepStatus::Passed,
        Err(_) if cancelled => StepStatus::Stopped,
        Err(msg) => {
            inner.errs[i] = msg.clone();
            note = format!(" ({msg})");
            StepStatus::Failed
        }
    };
    inner.status[i] = status;
    if status != StepStatus::Passed && !step.chain.is_empty() {
        inner.broken.insert(step.chain.clone());
    }
    let word = match status {
        StepStatus::Passed => "passed",
        StepStatus::Failed => "failed",
        StepStatus::Stopped => "stopped",
        StepStatus::Skipped => "skipped",
        StepStatus::NotRun => "not run",
    };
    if live {
        let last = stream_last.load(Ordering::Acquire);
        if last != 0 && last != b'\n' {
            let _ = inner.out.write_all(b"\n");
        }
        let _ = writeln!(
            inner.out,
            "{}: {} {word} in {}{note}",
            state.tier.as_str(),
            label(state.steps, i),
            format_duration_100ms(took),
        );
    } else {
        let _ = writeln!(
            inner.out,
            "{}: {} {word} in {}{note}: {}",
            state.tier.as_str(),
            label(state.steps, i),
            format_duration_100ms(took),
            step.command(),
        );
        let _ = inner.out.write_all(&buffer);
        if let Some(&last) = buffer.last()
            && last != b'\n'
        {
            let _ = inner.out.write_all(b"\n");
        }
    }
    if status == StepStatus::Failed && step.critical && inner.critical.is_none() {
        inner.critical = Some(i);
        state.cancel.store(true, Ordering::Release);
        state.wake_waiters();
    }
}

fn summarize(state: &ExecState<'_>, took: Duration) -> ExecOutcome {
    let mut inner = lock_inner(&state.inner);
    let mut bad = Vec::new();
    for (i, s) in inner.status.iter().enumerate() {
        if *s == StepStatus::Passed {
            continue;
        }
        let what = match s {
            StepStatus::Failed if state.steps[i].critical => "failed, critical",
            StepStatus::Failed => "failed",
            StepStatus::Stopped => "stopped",
            StepStatus::Skipped => "skipped, an earlier step of its chain did not pass",
            StepStatus::NotRun => "not run",
            StepStatus::Passed => continue,
        };
        let mut line = format!(
            "{}: {} {what}: {}: {}",
            state.tier.as_str(),
            label(state.steps, i),
            state.steps[i].why,
            state.steps[i].command(),
        );
        if !inner.errs[i].is_empty() {
            line.push_str(": ");
            line.push_str(&inner.errs[i]);
        }
        bad.push(line);
    }
    if bad.is_empty() {
        let _ = writeln!(
            inner.out,
            "{}: passed: {} steps in {}",
            state.tier.as_str(),
            state.steps.len(),
            format_duration_secs(took),
        );
        return ExecOutcome {
            passed: true,
            critical_failed: false,
            interrupted: false,
        };
    }
    let outcome = if let Some(crit_idx) = inner.critical {
        let _ = writeln!(
            inner.out,
            "{}: the critical step {} failed after {}; it stopped the rest",
            state.tier.as_str(),
            label(state.steps, crit_idx),
            format_duration_secs(took),
        );
        ExecOutcome {
            passed: false,
            critical_failed: true,
            interrupted: false,
        }
    } else if state.cancel.load(Ordering::Acquire) {
        let _ = writeln!(
            inner.out,
            "{}: interrupted after {}; the running steps and their children were ended",
            state.tier.as_str(),
            format_duration_secs(took),
        );
        ExecOutcome {
            passed: false,
            critical_failed: false,
            interrupted: true,
        }
    } else {
        let _ = writeln!(
            inner.out,
            "{}: failed after {}",
            state.tier.as_str(),
            format_duration_secs(took),
        );
        ExecOutcome {
            passed: false,
            critical_failed: false,
            interrupted: false,
        }
    };
    for line in bad {
        let _ = writeln!(inner.out, "{line}");
    }
    outcome
}

fn label(steps: &[Step], i: usize) -> String {
    format!("[{}/{} {}]", i + 1, steps.len(), steps[i].group.as_str())
}

fn format_duration_100ms(d: Duration) -> String {
    let tenths = (d.as_millis() + 50) / 100;
    let secs = tenths / 10;
    let frac = tenths % 10;
    if frac == 0 {
        format!("{secs}s")
    } else {
        format!("{secs}.{frac}s")
    }
}

fn format_duration_secs(d: Duration) -> String {
    let secs = (d.as_millis() + 500) / 1000;
    format!("{secs}s")
}

/// Runs a real step command in its own process group, streaming stdout and stderr chunks live
/// to `on_chunk` and killing the process group on cancellation.
pub fn run_step_command_streaming(
    root: &Path,
    tracer: &Tracer<'_>,
    cancel: &Arc<AtomicBool>,
    step: &Step,
    on_chunk: &(dyn Fn(&[u8]) + Sync),
) -> Result<(), String> {
    let began = monotonic_elapsed();
    let args = resolve_cached_tool_args(root, &step.dir, &step.args);
    let Some((program, rest)) = args.split_first() else {
        return Err("empty step command".to_owned());
    };
    let cwd = if step.dir.is_empty() {
        root.to_path_buf()
    } else {
        root.join(&step.dir)
    };
    let mut spec = CommandSpec::new(program.clone())
        .args(rest.iter().cloned())
        .cwd(cwd)
        .cancel(Arc::clone(cancel));
    spec.kill_grace = STEP_KILL_GRACE;
    for entry in &step.env {
        if let Some((k, v)) = entry.split_once('=') {
            spec = spec.env(k, v);
        }
    }
    let outcome = run_streaming(&spec, None, on_chunk).map_err(|e| format!("{program}: {e}"))?;
    tracer.since(
        &format!("step {}: {}", step.group.as_str(), step.command()),
        began,
    );
    if outcome.cancelled {
        Err("interrupted".to_owned())
    } else if outcome.output.success {
        Ok(())
    } else if outcome.output.code >= 0 {
        Err(format!("exit status {}", outcome.output.code))
    } else {
        Err("terminated by signal".to_owned())
    }
}

/// Runs a real step command in its own process group, writing output to `out` after completion.
pub fn run_step_command(
    root: &Path,
    tracer: &Tracer<'_>,
    cancel: &Arc<AtomicBool>,
    step: &Step,
    out: &mut dyn Write,
) -> Result<(), String> {
    let buf = Mutex::new(Vec::new());
    let on_chunk = |chunk: &[u8]| {
        let mut guard = match buf.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.extend_from_slice(chunk);
    };
    let res = run_step_command_streaming(root, tracer, cancel, step, &on_chunk);
    let bytes = match buf.into_inner() {
        Ok(b) => b,
        Err(p) => p.into_inner(),
    };
    if !bytes.is_empty() {
        let _ = out.write_all(&bytes);
    }
    res
}
