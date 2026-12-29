//! Branch recovery for interrupted or killed lands.

use std::io::Write;
use std::path::Path;

use sw_tools_core::fs::process_alive;
use sw_tools_core::time::now_utc;

use crate::LandError;
use crate::git::{git, kill_group_pid, lane_of, rebasing};
use crate::lock::try_lock;
use crate::state::{InProgress, LANDS_FILE, Record, ResultKind, State};

/// Restores the branch of a killed land named in `land-in-progress.json` and records a
/// `recovered` entry in `lands.jsonl`.
pub(crate) fn recover_stale(s: &State, own: &str, out: &mut dyn Write) -> Result<(), LandError> {
    let Some(p) = s.read_in_progress()? else {
        return Ok(());
    };
    let _ = writeln!(
        out,
        "land: a land of {}, pid {}, ended without finishing: restoring its branch",
        p.branch, p.pid
    );
    let mut rec = Record::new(now_utc(), p.branch.clone(), None);
    rec.worktree = p.worktree.clone();
    rec.orig = p.orig.clone();
    rec.head = p.head.clone();
    rec.result = ResultKind::Recovered;
    rec.lane = recovered_lane(&p.branch);

    let mut notes = Vec::new();
    if p.group > 1 && kill_group_pid(p.group) {
        notes.push(format!(
            "ended process group {}, which its check left running",
            p.group
        ));
    }
    if p.pid > 0 && process_alive(p.pid) {
        notes.push(format!("pid {} is in use again, by another process", p.pid));
    }

    let (detail, unrestored) = if p.branch == own {
        recover_branch(&p)?
    } else {
        match try_lock(&s.branch_lock(&p.branch))? {
            Some(lock) => {
                let res = recover_branch(&p)?;
                let _ = lock.release();
                res
            }
            None => (
                format!("a check of {} holds the branch: left as it is", p.branch),
                true,
            ),
        }
    };

    let mut parts = vec![detail];
    parts.extend(notes);
    rec.detail = parts.join("; ");
    rec.unrestored = unrestored;
    let _ = writeln!(out, "land: {}", rec.detail);
    s.append_json(LANDS_FILE, &rec)?;
    s.clear_in_progress()
}

/// Restores a killed land's branch when still at the tip the killed land left it, or leaves
/// it alone and marks `unrestored = true` otherwise.
fn recover_branch(p: &InProgress) -> Result<(String, bool), LandError> {
    let wt = Path::new(&p.worktree);
    if !wt.exists() {
        return Ok((
            format!("the worktree {} is gone: nothing to restore", p.worktree),
            false,
        ));
    }
    let mut aborted = "";
    if rebasing(wt) {
        git(wt, &["rebase", "--abort"])?;
        aborted = "aborted its rebase; ";
    }
    let cur = git(wt, &["rev-parse", "HEAD"])?;
    let checked_out = git(wt, &["symbolic-ref", "--short", "-q", "HEAD"]).unwrap_or_default();
    let status = git(wt, &["status", "--porcelain"])?;
    let is_ancestor = git(
        wt,
        &["merge-base", "--is-ancestor", &cur, "refs/heads/main"],
    )
    .is_ok();

    let short_cur = &cur[..cur.len().min(12)];
    let short_orig = &p.orig[..p.orig.len().min(12)];

    if checked_out != p.branch {
        return Ok((
            format!(
                "{aborted}{} has {checked_out:?} checked out, not {}: left as it is",
                p.worktree, p.branch
            ),
            true,
        ));
    }
    if cur == p.orig {
        return Ok((
            format!("{aborted}{} was at its original tip", p.branch),
            false,
        ));
    }
    if is_ancestor {
        return Ok((
            format!(
                "{aborted}{} had landed: main holds its tip {short_cur}",
                p.branch
            ),
            false,
        ));
    }
    if cur != p.head {
        return Ok((
            format!(
                "{aborted}{} moved since, to {short_cur}: left as it is",
                p.branch
            ),
            true,
        ));
    }
    if !status.is_empty() {
        return Ok((
            format!("{aborted}{} has changes: left at {short_cur}", p.worktree),
            true,
        ));
    }
    git(wt, &["reset", "-q", "--hard", &p.orig])?;
    Ok((
        format!(
            "{aborted}restored {} to its original tip {short_orig}; the rebased tip was {cur}",
            p.branch
        ),
        false,
    ))
}

fn recovered_lane(branch: &str) -> String {
    lane_of(branch, None)
        .map(|(name, _)| name)
        .unwrap_or_default()
}
