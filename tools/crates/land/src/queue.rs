//! Local merge queue (`Queue::land` and `Queue::check`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sw_lane::{primary_hooks, unsafe_config};
use sw_tools_core::atomic::ensure_dir;
use sw_tools_core::time::{monotonic_elapsed, now_utc};

use crate::LandError;
use crate::attempt::Attempt;
use crate::git::{generate_registers, git, holding, lane_of, make_check, rebasing};
use crate::harness_build::HarnessOutcome;
use crate::harness_populate::{harness_after_land, populate_harness};
use crate::lane::{LaneCheckFn, forge_lane_check};
use crate::lock::{Lock, take_lock};
use crate::ratchet::{RatchetOrOther, check_ratchet, skip_ratchet};
use crate::recover::recover_stale;
use crate::state::{LANDS_FILE, Record, ResultKind, State, Tier};

/// Callback running checks for a tier in a worktree.
pub type CheckFn<'a> =
    &'a dyn Fn(&Path, Tier, &mut dyn Write, Option<&Arc<AtomicBool>>) -> Result<(), LandError>;

/// Callback regenerating register indexes in a worktree.
pub type GenerateFn<'a> =
    &'a dyn Fn(&Path, &mut dyn Write, Option<&Arc<AtomicBool>>) -> Result<(), LandError>;

/// Callback building the prebuilt harness after a land.
pub type HarnessFn<'a> = &'a dyn Fn(
    &Path,
    &str,
    &mut dyn Write,
    Option<&Arc<AtomicBool>>,
) -> Result<HarnessOutcome, LandError>;

/// Callback checking the static-debt ratchet on `base..head`.
pub type RatchetFn<'a> = &'a dyn Fn(
    &Path,
    &str,
    &str,
    &mut dyn Write,
    Option<&Arc<AtomicBool>>,
) -> Result<(), RatchetOrOther>;

/// Callback pruning build caches after a land.
pub type PruneFn<'a> = &'a dyn Fn(&Path) -> Result<String, LandError>;

/// Configuration for a local merge queue rooted at `dir`.
pub struct Queue<'a> {
    /// Any directory inside the repository.
    pub dir: PathBuf,
    /// Checks run in the branch's worktree.
    pub checks: CheckFn<'a>,
    /// Register generator callback.
    pub generate: GenerateFn<'a>,
    /// Optional post-land harness build (`None` skips harness build).
    pub harness: Option<HarnessFn<'a>>,
    /// Optional lane check (`None` skips lane check).
    pub lane_check: Option<LaneCheckFn<'a>>,
    /// Optional static-debt ratchet check (`None` skips ratchet check).
    pub ratchet: Option<RatchetFn<'a>>,
    /// Optional post-land prune (`None` skips prune).
    pub prune: Option<PruneFn<'a>>,
    /// Output sink for progress and check logs.
    pub out: &'a mut dyn Write,
    /// Allow merge commits on lane branches (testing hook).
    pub allow_merges: bool,
    /// Cooperative cancellation flag.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Optional hook called when the queue finds `land.lock` held.
    pub on_wait: Option<&'a dyn Fn()>,
}

impl std::fmt::Debug for Queue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Queue")
            .field("dir", &self.dir)
            .field("allow_merges", &self.allow_merges)
            .field("has_harness", &self.harness.is_some())
            .field("has_lane_check", &self.lane_check.is_some())
            .field("has_ratchet", &self.ratchet.is_some())
            .field("has_prune", &self.prune.is_some())
            .finish_non_exhaustive()
    }
}

fn default_ratchet(
    dir: &Path,
    base: &str,
    head: &str,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), RatchetOrOther> {
    check_ratchet(dir, base, head, false, out, cancel)
}

impl<'a> Queue<'a> {
    /// Creates a queue using the default real checks, register generator, harness, lane check,
    /// and ratchet (respecting `SOMEWHERE_LAND_SKIP_RATCHET=1`).
    pub fn new(dir: PathBuf, out: &'a mut dyn Write) -> Self {
        Self {
            dir,
            checks: &make_check,
            generate: &generate_registers,
            harness: Some(&populate_harness),
            lane_check: Some(&forge_lane_check),
            ratchet: if skip_ratchet() {
                None
            } else {
                Some(&default_ratchet)
            },
            prune: None,
            out,
            allow_merges: false,
            cancel: None,
            on_wait: None,
        }
    }

    fn state(&self) -> Result<State, LandError> {
        let common = git(
            &self.dir,
            &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        )?;
        let dir = PathBuf::from(common).join("somewhere");
        ensure_dir(&dir, 0o755)?;
        Ok(State { dir })
    }

    fn lock_branch(&mut self, s: &State, branch: &str) -> Result<Lock, LandError> {
        let path = s.branch_lock(branch);
        let cancel = self.cancel.as_ref();
        let out = &mut *self.out;
        let (lock, _) = take_lock(&path, cancel, || {
            let _ = writeln!(
                out,
                "land: waiting for the check or land of {branch} that is running to end"
            );
        })?;
        Ok(lock)
    }

    /// Lands `branch` onto local `main` and appends its record to `lands.jsonl`.
    pub fn land(&mut self, branch: &str, tier: Tier) -> Result<Record, LandError> {
        let start_wall = now_utc();
        let start_mono = monotonic_elapsed();
        let mut rec = Record::new(start_wall, branch, Some(tier));
        let s = self.state()?;

        if let Err(err) = valid_branch(branch) {
            return finish_result(&s, self.out, rec, ResultKind::Refused, err, start_mono);
        }

        let branch_lock = match self.lock_branch(&s, branch) {
            Ok(l) => l,
            Err(err) => {
                let kind = if self.is_cancelled() {
                    ResultKind::Interrupted
                } else {
                    ResultKind::Failed
                };
                return finish_result(&s, self.out, rec, kind, err, start_mono);
            }
        };

        let mut began_wait: Option<Duration> = None;
        let queue_lock_path = s.queue_lock();
        let wait_res = take_lock(&queue_lock_path, self.cancel.as_ref(), || {
            let holder = match s.read_in_progress() {
                Ok(Some(p)) => format!("the land of {}, pid {}", p.branch, p.pid),
                _ => "another land".to_owned(),
            };
            let _ = writeln!(self.out, "land: waiting for the lock, held by {holder}");
            began_wait = Some(monotonic_elapsed());
            if let Some(cb) = self.on_wait {
                cb();
            }
        });
        if let Some(began) = began_wait {
            let waited = monotonic_elapsed().saturating_sub(began);
            rec.lock_wait_ms = i64::try_from(waited.as_millis()).unwrap_or(i64::MAX);
        }
        let queue_lock = match wait_res {
            Ok((l, _)) => l,
            Err(err) => {
                let kind = if self.is_cancelled() {
                    ResultKind::Interrupted
                } else {
                    ResultKind::Failed
                };
                return finish_result(&s, self.out, rec, kind, err, start_mono);
            }
        };
        if rec.lock_wait_ms > 0 {
            let _ = writeln!(self.out, "land: took the lock after {}ms", rec.lock_wait_ms);
        }

        if let Err(err) = recover_stale(&s, branch, self.out) {
            return finish_result(
                &s,
                self.out,
                rec,
                ResultKind::Failed,
                LandError::Message(format!("restore the branch of a killed land: {err}")),
                start_mono,
            );
        }

        let dir = match begin_attempt(&self.dir, &mut rec, self.out) {
            Ok(d) => d,
            Err(err) => {
                return finish_result(&s, self.out, rec, ResultKind::Refused, err, start_mono);
            }
        };

        let mut att = Attempt {
            q_dir: self.dir.clone(),
            s: s.clone(),
            dir,
            track: true,
            group: 0,
            start_wall,
            allow_merges: self.allow_merges,
            cancel: self.cancel.clone(),
        };
        if let Err(err) = att.progress(&rec) {
            return finish_result(&s, self.out, rec, ResultKind::Failed, err, start_mono);
        }

        let (mut result, mut err) = att.run_land(
            &mut rec,
            tier,
            self.checks,
            self.generate,
            self.lane_check,
            self.ratchet,
            self.out,
        );
        if result != ResultKind::Landed {
            match att.restore(&rec, self.out) {
                Ok(Some(restored)) => result = restored,
                Ok(None) => {}
                Err(rerr) => err = Some(join_err(err, rerr)),
            }
        }
        if let Err(cerr) = s.clear_in_progress() {
            err = Some(join_err(err, cerr));
        }

        let (landed, res_err) = finish_record(&s, self.out, rec, result, err, start_mono);
        let landed_ok = result == ResultKind::Landed && res_err.is_none();
        drop(queue_lock);
        drop(branch_lock);

        if landed_ok {
            if let Some(prune) = self.prune {
                match prune(&self.dir) {
                    Ok(summary) => {
                        if !summary.is_empty() {
                            let _ = writeln!(self.out, "land: prune: {summary}");
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(self.out, "land: prune: {e}");
                    }
                }
            }
            if let Some(harness) = self.harness {
                harness_after_land(
                    &self.dir,
                    &s,
                    &landed,
                    harness,
                    self.out,
                    self.cancel.as_ref(),
                );
            }
        }

        match res_err {
            Some(e) => Err(e),
            None => Ok(landed),
        }
    }

    /// Checks `branch` without holding the queue lock or moving `main`.
    pub fn check(&mut self, branch: &str, tier: Tier) -> Result<Record, LandError> {
        let start_wall = now_utc();
        let start_mono = monotonic_elapsed();
        let mut rec = Record::new(start_wall, branch, Some(tier));
        let s = self.state()?;
        if let Err(err) = valid_branch(branch) {
            rec.result = ResultKind::Refused;
            return Err(err);
        }
        let _branch_lock = self.lock_branch(&s, branch)?;
        let dir = begin_attempt(&self.dir, &mut rec, self.out)?;
        let att = Attempt {
            q_dir: self.dir.clone(),
            s,
            dir,
            track: false,
            group: 0,
            start_wall,
            allow_merges: self.allow_merges,
            cancel: self.cancel.clone(),
        };
        let (mut result, mut err) = att.prepare(&mut rec, self.out);
        if err.is_none() {
            (result, err) = att.regenerate(&mut rec, self.generate, self.out);
        }
        if err.is_none() {
            (result, err) = att.ratchet_check(&rec, self.ratchet, self.out);
        }
        if err.is_none() {
            (result, err) = att.run_checks(&mut rec, tier, self.checks, self.out);
        }
        rec.duration_ms = i64::try_from(monotonic_elapsed().saturating_sub(start_mono).as_millis())
            .unwrap_or(i64::MAX);
        if let Some(e) = err {
            let final_err = match att.restore(&rec, self.out) {
                Ok(Some(restored)) => {
                    result = restored;
                    e
                }
                Ok(None) => e,
                Err(rerr) => join_err(Some(e), rerr),
            };
            rec.result = result;
            return Err(final_err);
        }
        rec.result = ResultKind::Landed;
        let short_base = &rec.base[..rec.base.len().min(12)];
        let short_head = &rec.head[..rec.head.len().min(12)];
        let _ = writeln!(
            self.out,
            "land: passed: {branch} is left rebased on main {short_base}, at {short_head}"
        );
        Ok(rec)
    }

    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Acquire))
    }
}

fn valid_branch(branch: &str) -> Result<(), LandError> {
    match branch {
        "" => Err(LandError::Message("name the branch to land".to_owned())),
        "main" | "refs/heads/main" => Err(LandError::Message(
            "main is the branch the queue lands on, not one it lands".to_owned(),
        )),
        _ => Ok(()),
    }
}

fn finish_result(
    s: &State,
    out: &mut dyn Write,
    rec: Record,
    result: ResultKind,
    err: LandError,
    start_mono: Duration,
) -> Result<Record, LandError> {
    let (_rec, final_err) = finish_record(s, out, rec, result, Some(err), start_mono);
    Err(final_err.unwrap_or_else(|| LandError::Message(result.to_string())))
}

fn finish_record(
    s: &State,
    out: &mut dyn Write,
    mut rec: Record,
    result: ResultKind,
    err: Option<LandError>,
    start_mono: Duration,
) -> (Record, Option<LandError>) {
    rec.result = result;
    if let Some(ref e) = err {
        rec.detail = e.to_string();
    }
    rec.duration_ms = i64::try_from(monotonic_elapsed().saturating_sub(start_mono).as_millis())
        .unwrap_or(i64::MAX);
    let mut final_err = err;
    if let Err(aerr) = s.append_json(LANDS_FILE, &rec) {
        final_err = Some(join_err(final_err, aerr));
    }
    let _ = writeln!(out, "land: {}: {}", rec.result, rec.branch);
    (rec, final_err)
}

fn join_err(first: Option<LandError>, second: LandError) -> LandError {
    match first {
        None => second,
        Some(a) => LandError::Message(format!("{a}; {second}")),
    }
}

fn begin_attempt(
    q_dir: &Path,
    rec: &mut Record,
    out: &mut dyn Write,
) -> Result<PathBuf, LandError> {
    let short = rec
        .branch
        .strip_prefix("refs/heads/")
        .unwrap_or(&rec.branch);
    let Some(w) = holding(q_dir, short)? else {
        return Err(LandError::Message(format!(
            "{} is checked out in no worktree; the queue rebases a branch in its own worktree",
            rec.branch
        )));
    };
    rec.worktree = w.path.to_string_lossy().into_owned();
    rec.orig = w.head.clone();
    rec.head = w.head;
    let (lane, why) = lane_of(&rec.branch, Some(&w.path))?;
    rec.lane = lane;
    rec.not_lane_checked = why;
    if !rec.not_lane_checked.is_empty() {
        let _ = writeln!(out, "land: not lane-checked: {}", rec.not_lane_checked);
    }
    let common = git(
        &w.path,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let bad = unsafe_config(&w.path, &primary_hooks(Path::new(&common)))?;
    if !bad.is_empty() {
        return Err(LandError::Message(format!(
            "the repository's configuration holds keys that could run a program inside the queue or change what git reports; remove them and land again:\n  {}",
            bad.join("\n  ")
        )));
    }
    if rebasing(&w.path) {
        return Err(LandError::Message(format!(
            "a rebase is in progress in {}",
            w.path.display()
        )));
    }
    let status = git(&w.path, &["status", "--porcelain"])?;
    if !status.is_empty() {
        return Err(LandError::Message(format!(
            "the worktree {} has changes; commit them or set them aside:\n{status}",
            w.path.display()
        )));
    }
    Ok(w.path)
}
