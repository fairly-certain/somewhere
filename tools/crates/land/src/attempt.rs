//! Per-branch attempt execution for `Queue::land` and `Queue::check`.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use jiff::Timestamp;
use sw_tools_core::time::{monotonic_elapsed, now_utc};

use crate::LandError;
use crate::git::{git, git_paths, holding, overwritten, rebasing};
use crate::lane::{LaneCheckFn, run_lane_check};
use crate::queue::{CheckFn, GenerateFn, RatchetFn};
use crate::ratchet::RatchetOrOther;
use crate::state::{
    CHECKS_CACHED, CHECKS_RAN, InProgress, PASSES_FILE, Pass, Record, ResultKind, State, Tier,
    read_json_lines,
};

const GENERATED_TRAILER: &str = "Sw-Generated";
const GENERATED_VALUE: &str = "registers";
const GENERATED_SUBJECT: &str = "docs(registers): generate the indexes";

pub(crate) const GENERATED_FILES: &[&str] = &[
    "docs/proposals/forge/core-platform/findings.md",
    "docs/proposals/forge/core-platform/implementation-log.md",
];

pub(crate) struct Attempt {
    pub q_dir: PathBuf,
    pub s: State,
    pub dir: PathBuf,
    pub track: bool,
    pub group: u32,
    pub start_wall: Timestamp,
    pub allow_merges: bool,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Attempt {
    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Acquire))
    }

    fn in_progress(&self, rec: &Record) -> InProgress {
        InProgress {
            branch: rec.branch.clone(),
            worktree: self.dir.to_string_lossy().into_owned(),
            orig: rec.orig.clone(),
            head: rec.head.clone(),
            pid: std::process::id(),
            group: self.group,
            started: self.start_wall,
        }
    }

    pub(crate) fn progress(&self, rec: &Record) -> Result<(), LandError> {
        if !self.track {
            return Ok(());
        }
        self.s.write_in_progress(&self.in_progress(rec))
    }

    fn mark(&self, rec: &mut Record) -> Result<(), LandError> {
        rec.head = git(&self.dir, &["rev-parse", "HEAD"])?;
        self.progress(rec)
    }

    fn changed(&self, rec: &Record) -> Result<String, LandError> {
        let tip = git(&self.dir, &["rev-parse", "HEAD"])?;
        let status = git(&self.dir, &["status", "--porcelain"])?;
        let mut what = Vec::new();
        if tip != rec.head {
            what.push(format!(
                "the tip is {tip}, not {} as the queue left it",
                rec.head
            ));
        }
        if !status.is_empty() {
            let joined = status.lines().collect::<Vec<_>>().join(", ");
            what.push(format!("the worktree has changes: {joined}"));
        }
        Ok(what.join("; "))
    }

    fn unchanged(&self, rec: &Record, when: &str) -> Result<(), (ResultKind, LandError)> {
        let what = self.changed(rec).map_err(|e| (ResultKind::Failed, e))?;
        if !what.is_empty() {
            return Err((
                ResultKind::ChangedDuringCheck,
                LandError::Message(format!(
                    "{} changed under the queue, {when}: {what}",
                    rec.branch
                )),
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_land(
        &mut self,
        rec: &mut Record,
        tier: Tier,
        checks: CheckFn<'_>,
        generate: GenerateFn<'_>,
        lane_check: Option<LaneCheckFn<'_>>,
        ratchet: Option<RatchetFn<'_>>,
        out: &mut dyn Write,
    ) -> (ResultKind, Option<LandError>) {
        for attempt_no in 1..=2 {
            let (mut res, mut err) = self.prepare(rec, out);
            if err.is_none() {
                (res, err) = self.eval_lane(rec, lane_check, out);
            }
            if err.is_none() {
                (res, err) = self.regenerate(rec, generate, out);
            }
            if err.is_none() {
                (res, err) = self.ratchet_check(rec, ratchet, out);
            }
            if err.is_none() {
                (res, err) = self.run_checks(rec, tier, checks, out);
            }
            if err.is_none()
                && let Err((k, e)) = self.unchanged(rec, "before it moved main")
            {
                (res, err) = (k, Some(e));
            }
            if err.is_some() {
                return (res, err);
            }
            match self.move_main(rec) {
                Ok(true) => {
                    let short = &rec.head[..rec.head.len().min(12)];
                    let _ = writeln!(
                        out,
                        "land: main is now {short}, with {} commits of {}",
                        rec.commits.len(),
                        rec.branch
                    );
                    return (ResultKind::Landed, None);
                }
                Ok(false) if attempt_no == 1 => {
                    let _ = writeln!(out, "land: main moved during the land: rebasing again");
                }
                Ok(false) => {
                    return (
                        ResultKind::Conflict,
                        Some(LandError::Message(
                            "main moved during the land, twice".to_owned(),
                        )),
                    );
                }
                Err((k, e)) => return (k, Some(e)),
            }
        }
        (
            ResultKind::Failed,
            Some(LandError::Message("unreachable".to_owned())),
        )
    }

    fn eval_lane(
        &self,
        rec: &mut Record,
        lane_check: Option<LaneCheckFn<'_>>,
        out: &mut dyn Write,
    ) -> (ResultKind, Option<LandError>) {
        let snap = self.in_progress(rec);
        match self.s.with_spawn_pgid(self.track, snap, out, |out| {
            run_lane_check(
                &self.q_dir,
                &self.s,
                &self.dir,
                rec,
                self.allow_merges,
                lane_check,
                out,
                self.cancel.as_ref(),
            )
        }) {
            Ok(None) => (ResultKind::Landed, None),
            Ok(Some(kind)) => (
                kind,
                Some(LandError::Message(
                    "the lane check found no primary checkout".to_owned(),
                )),
            ),
            Err(e) => {
                let msg = e.to_string();
                if let Some(rest) = msg.strip_prefix("__LANE_REFUSED__:") {
                    (
                        ResultKind::LaneRefused,
                        Some(LandError::Message(rest.to_owned())),
                    )
                } else if let Some(rest) = msg.strip_prefix("__LANE_ERROR__:") {
                    (
                        ResultKind::LaneError,
                        Some(LandError::Message(rest.to_owned())),
                    )
                } else if let Some(rest) = msg.strip_prefix("__INTERRUPTED__:") {
                    (
                        ResultKind::Interrupted,
                        Some(LandError::Message(rest.to_owned())),
                    )
                } else {
                    (ResultKind::LaneError, Some(e))
                }
            }
        }
    }

    pub(crate) fn ratchet_check(
        &self,
        rec: &Record,
        ratchet: Option<RatchetFn<'_>>,
        out: &mut dyn Write,
    ) -> (ResultKind, Option<LandError>) {
        let Some(r) = ratchet else {
            return (ResultKind::Landed, None);
        };
        if self.is_cancelled() {
            return (
                ResultKind::Interrupted,
                Some(LandError::Message("interrupted".to_owned())),
            );
        }
        match r(&self.dir, &rec.base, &rec.head, out, self.cancel.as_ref()) {
            Ok(()) => (ResultKind::Landed, None),
            Err(_) if self.is_cancelled() => (
                ResultKind::Interrupted,
                Some(LandError::Message("interrupted".to_owned())),
            ),
            Err(RatchetOrOther::Ratchet(re)) => (
                ResultKind::RatchetRefused,
                Some(LandError::Message(re.to_string())),
            ),
            Err(RatchetOrOther::Other(e)) => (
                ResultKind::CheckFailed,
                Some(LandError::Message(format!(
                    "static debt ratchet check: {e}"
                ))),
            ),
        }
    }

    fn tip_is_generated(&self) -> Result<bool, LandError> {
        let fmt_arg = format!("--format=%(trailers:key={GENERATED_TRAILER},valueonly)");
        let trailer = git(&self.dir, &["log", "-1", &fmt_arg])?;
        if trailer.trim() != GENERATED_VALUE {
            return Ok(false);
        }
        let files = git_paths(
            &self.dir,
            &[
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "-r",
                "--root",
                "-z",
                "HEAD",
            ],
        )?;
        let others: Vec<&str> = files
            .iter()
            .map(String::as_str)
            .filter(|f| !GENERATED_FILES.contains(f))
            .collect();
        if !others.is_empty() {
            return Err(LandError::Message(format!(
                "the tip commit carries the trailer {GENERATED_TRAILER}: {GENERATED_VALUE} but also changes {}, so it is not a generated commit the queue may drop; take the trailer out of its message and land again",
                others.join(", ")
            )));
        }
        Ok(true)
    }

    pub(crate) fn prepare(
        &self,
        rec: &mut Record,
        out: &mut dyn Write,
    ) -> (ResultKind, Option<LandError>) {
        match self.tip_is_generated() {
            Ok(true) => {
                if let Err(e) = git(&self.dir, &["reset", "-q", "--hard", "HEAD~1"]) {
                    return (ResultKind::Failed, Some(e.into()));
                }
                let _ = writeln!(
                    out,
                    "land: dropped the generated register commit at the tip"
                );
                if let Err(e) = self.mark(rec) {
                    return (ResultKind::Failed, Some(e));
                }
            }
            Ok(false) => {}
            Err(e) => return (ResultKind::Refused, Some(e)),
        }
        let base = match git(&self.dir, &["rev-parse", "refs/heads/main"]) {
            Ok(b) => b,
            Err(e) => return (ResultKind::Failed, Some(e.into())),
        };
        rec.base = base.clone();
        if !rec.not_lane_checked.is_empty() {
            let rng = format!("HEAD..{base}");
            if let Ok(missing) = git(&self.dir, &["rev-list", "--max-count=1", &rng])
                && missing.is_empty()
            {
                return self.list_commits(rec);
            }
        }
        let short_base = &base[..base.len().min(12)];
        let _ = writeln!(
            out,
            "land: rebasing {} on main {short_base} in {}",
            rec.branch,
            self.dir.display()
        );
        if let Err(e) = git(&self.dir, &["rebase", "-q", &base]) {
            if rebasing(&self.dir) {
                let _ = git(&self.dir, &["rebase", "--abort"]);
            }
            return (
                ResultKind::Conflict,
                Some(LandError::Message(format!(
                    "rebase on main {short_base}: {e}"
                ))),
            );
        }
        if let Err(e) = self.mark(rec) {
            return (ResultKind::Failed, Some(e));
        }
        self.list_commits(rec)
    }

    pub(crate) fn regenerate(
        &self,
        rec: &mut Record,
        generate: GenerateFn<'_>,
        out: &mut dyn Write,
    ) -> (ResultKind, Option<LandError>) {
        if self.is_cancelled() {
            return (
                ResultKind::Interrupted,
                Some(LandError::Message("interrupted".to_owned())),
            );
        }
        let snap = self.in_progress(rec);
        if let Err(e) = self.s.with_spawn_pgid(self.track, snap, out, |out| {
            generate(&self.dir, out, self.cancel.as_ref())
        }) {
            let kind = if self.is_cancelled() {
                ResultKind::Interrupted
            } else {
                ResultKind::CheckFailed
            };
            let _ = self.discard_generated();
            return (
                kind,
                Some(LandError::Message(format!("generate the registers: {e}"))),
            );
        }
        if let Err(e) = self.commit_generated(rec, out) {
            let _ = self.discard_generated();
            return (ResultKind::CheckFailed, Some(e));
        }
        self.list_commits(rec)
    }

    fn list_commits(&self, rec: &mut Record) -> (ResultKind, Option<LandError>) {
        let rng = format!("{}..HEAD", rec.base);
        match git(&self.dir, &["rev-list", "--reverse", &rng]) {
            Ok(text) => {
                rec.commits = text.split_whitespace().map(str::to_owned).collect();
                (ResultKind::Landed, None)
            }
            Err(e) => (ResultKind::Failed, Some(e.into())),
        }
    }

    fn generated_changes(&self) -> Result<Vec<&'static str>, LandError> {
        let mut changed = Vec::new();
        for f in GENERATED_FILES {
            let status = git(&self.dir, &["status", "--porcelain", "--", f])?;
            if !status.is_empty() {
                changed.push(*f);
            }
        }
        Ok(changed)
    }

    fn commit_generated(&self, rec: &mut Record, out: &mut dyn Write) -> Result<(), LandError> {
        let changed = self.generated_changes()?;
        if changed.is_empty() {
            return Ok(());
        }
        let mut add_args = vec!["add", "--"];
        add_args.extend(changed.iter().copied());
        git(&self.dir, &add_args)?;
        let trailer = format!("{GENERATED_TRAILER}: {GENERATED_VALUE}");
        let mut commit_args = vec![
            "commit",
            "-q",
            "-m",
            GENERATED_SUBJECT,
            "--trailer",
            &trailer,
            "--",
        ];
        commit_args.extend(changed.iter().copied());
        git(&self.dir, &commit_args)
            .map_err(|e| LandError::Message(format!("commit the generated registers: {e}")))?;
        let _ = writeln!(out, "land: committed the regenerated register indexes");
        self.mark(rec)
    }

    fn discard_generated(&self) -> Result<(), LandError> {
        for f in self.generated_changes()? {
            let spec = format!("HEAD:{f}");
            if git(&self.dir, &["cat-file", "-e", &spec]).is_ok() {
                git(
                    &self.dir,
                    &[
                        "restore",
                        "--source=HEAD",
                        "--staged",
                        "--worktree",
                        "--",
                        f,
                    ],
                )?;
                continue;
            }
            let _ = git(
                &self.dir,
                &["rm", "-q", "--cached", "--ignore-unmatch", "--", f],
            );
            match std::fs::remove_file(self.dir.join(f)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(LandError::Message(format!("{f}: {e}"))),
            }
        }
        Ok(())
    }

    pub(crate) fn run_checks(
        &self,
        rec: &mut Record,
        tier: Tier,
        checks: CheckFn<'_>,
        out: &mut dyn Write,
    ) -> (ResultKind, Option<LandError>) {
        let passes: Vec<Pass> = match read_json_lines(&self.s.path(PASSES_FILE), out) {
            Ok(p) => p,
            Err(e) => return (ResultKind::Failed, Some(e)),
        };
        let short_head = &rec.head[..rec.head.len().min(12)];
        for p in passes {
            if p.head == rec.head && p.tier.covers(tier) {
                rec.checks = CHECKS_CACHED.to_owned();
                rec.tier_run = Some(p.tier);
                let _ = writeln!(
                    out,
                    "land: {} passed at {short_head} on {}: not running it again",
                    p.tier, p.at
                );
                return (ResultKind::Landed, None);
            }
        }
        rec.checks = CHECKS_RAN.to_owned();
        rec.tier_run = Some(tier);
        let _ = writeln!(out, "land: running {tier} at {short_head}");
        let began = monotonic_elapsed();
        let snap = self.in_progress(rec);
        let res = self.s.with_spawn_pgid(self.track, snap, out, |out| {
            checks(&self.dir, tier, out, self.cancel.as_ref())
        });
        rec.check_ms = i64::try_from(monotonic_elapsed().saturating_sub(began).as_millis())
            .unwrap_or(i64::MAX);
        if self.is_cancelled() {
            return (
                ResultKind::Interrupted,
                Some(LandError::Message(format!("interrupted during {tier}"))),
            );
        }
        if let Err(e) = res {
            return (
                ResultKind::CheckFailed,
                Some(LandError::Message(format!("{tier} failed: {e}"))),
            );
        }
        if let Err((k, e)) = self.unchanged(rec, &format!("during {tier}")) {
            return (k, Some(e));
        }
        if let Err(e) = self.s.append_json(
            PASSES_FILE,
            &Pass {
                at: now_utc(),
                branch: rec.branch.clone(),
                worktree: self.dir.to_string_lossy().into_owned(),
                head: rec.head.clone(),
                tier,
            },
        ) {
            return (ResultKind::Failed, Some(e));
        }
        (ResultKind::Landed, None)
    }

    fn move_main(&self, rec: &Record) -> Result<bool, (ResultKind, LandError)> {
        let moved_on =
            || git(&self.q_dir, &["rev-parse", "refs/heads/main"]).is_ok_and(|cur| cur != rec.base);
        let holder = holding(&self.q_dir, "main").map_err(|e| (ResultKind::Failed, e.into()))?;
        let Some(h) = holder else {
            let msg = format!("sw-land: {}", rec.branch);
            if let Err(e) = git(
                &self.q_dir,
                &[
                    "update-ref",
                    "-m",
                    &msg,
                    "refs/heads/main",
                    &rec.head,
                    &rec.base,
                ],
            ) {
                if moved_on() {
                    return Ok(false);
                }
                return Err((ResultKind::Failed, e.into()));
            }
            return Ok(true);
        };
        if moved_on() {
            return Ok(false);
        }
        if let Err(e) = git(&h.path, &["merge", "-q", "--ff-only", &rec.head]) {
            if moved_on() {
                return Ok(false);
            }
            let files = overwritten(&e.stderr);
            if !files.is_empty() {
                return Err((
                    ResultKind::PrimaryDirty,
                    LandError::Message(format!(
                        "the checkout of main in {} has changes to {}, which the fast-forward would overwrite",
                        h.path.display(),
                        files.join(", ")
                    )),
                ));
            }
            return Err((ResultKind::Failed, e.into()));
        }
        Ok(true)
    }

    pub(crate) fn restore(
        &self,
        rec: &Record,
        out: &mut dyn Write,
    ) -> Result<Option<ResultKind>, LandError> {
        if rebasing(&self.dir) {
            git(&self.dir, &["rebase", "--abort"])?;
        }
        let what = self.changed(rec)?;
        let tip = git(&self.dir, &["rev-parse", "HEAD"])?;
        if !what.is_empty() {
            let _ = writeln!(
                out,
                "land: left {} as it is, at {tip}; its original tip was {}",
                rec.branch, rec.orig
            );
            return Ok(Some(ResultKind::ChangedDuringCheck));
        }
        if tip == rec.orig {
            return Ok(None);
        }
        git(&self.dir, &["reset", "-q", "--hard", &rec.orig])?;
        let short_orig = &rec.orig[..rec.orig.len().min(12)];
        let _ = writeln!(
            out,
            "land: restored {} to its original tip {short_orig}; the rebased tip was {tip}",
            rec.branch
        );
        Ok(None)
    }
}
