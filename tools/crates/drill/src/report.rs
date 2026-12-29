//! Human-readable instructions, Markdown verdict table, and drill evidence report.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use jiff::SignedDuration;

use crate::judge::passed;
use crate::types::{
    Case, Observation, Row, Snapshot, format_duration, round_minutes, round_seconds, stamp,
};

/// Computes how long the person must stay away (minimum 10 minutes).
pub fn away_for(s: &Snapshot) -> SignedDuration {
    let mut away = SignedDuration::from_secs(600);
    if let Some(r) = s.wait()
        && let Some(next_at) = r.next_at
    {
        let until = next_at.duration_since(s.daemon_now) + SignedDuration::from_secs(120);
        if until > away {
            away = until;
        }
    }
    round_minutes(away)
}

/// Formats instructions telling the person what to do between the two halves.
pub fn instructions(s: &Snapshot) -> String {
    let away = away_for(s);
    let mut b = String::new();
    let _ = writeln!(
        b,
        "Before {}: daemon {} at epoch {}, cursor {}.",
        s.case, s.daemon.id, s.daemon.epoch, s.cursor
    );
    if let Some(r) = s.wait()
        && let Some(next_at) = r.next_at
    {
        let _ = writeln!(
            b,
            "The due wait {} ({}) next reads at {}, every {}.",
            r.id,
            r.key,
            stamp(next_at),
            format_duration(r.shortest())
        );
    }
    let _ = writeln!(
        b,
        "{} recurring reads, {} pending lookups, {} event streams open.\n",
        s.reads.len(),
        s.pending.len(),
        s.load.streams
    );
    b.push_str(
        "Close every client first: the Forge app, and every terminal running forge, forge mcp or an agent.\n",
    );
    match s.case {
        Case::Sleep => {
            let _ = writeln!(
                b,
                "Then close the lid for at least {}. Do not open it early. Do not log out or restart.",
                format_duration(away)
            );
        }
        Case::Logout => {
            let _ = writeln!(
                b,
                "Then log out of the Mac, stay logged out for at least {}, and log in again. Do not restart.",
                format_duration(away)
            );
        }
        Case::Restart => {
            let _ = writeln!(
                b,
                "Then restart the Mac, wait until at least {} has passed from now, and log in.",
                format_duration(away)
            );
        }
    }
    b.push_str(
        "Open no Forge client before the after half runs, and run no forge command over ssh: a connection to the socket starts forged on its own.\n",
    );
    if s.case.stops() {
        b.push_str(
            "A launchd user agent runs from login to logout: forged stops at logout and starts again at the next login. Work that falls due while you are logged out runs once at that login.\n",
        );
    }
    b
}

/// Formats verdict rows as a Markdown table.
pub fn table(rows: &[Row]) -> String {
    let mut b = String::from("| Check | Verdict | Detail |\n| --- | --- | --- |\n");
    for r in rows {
        let _ = writeln!(
            b,
            "| {} | {} | {} |",
            r.check,
            r.verdict,
            r.detail.replace('|', "/")
        );
    }
    b
}

/// Formats the full Markdown evidence report for one drill run.
pub fn evidence(obs: &Observation, rows: &[Row]) -> String {
    let (b, a) = (&obs.before, &obs.after);
    let mut out = String::new();
    let verdict = if passed(rows) { "pass" } else { "FAIL" };
    let wall = a.taken.duration_since(b.taken);
    let awake = SignedDuration::from_nanos(i64::wrapping_sub(a.awake_ns, b.awake_ns));

    let _ = writeln!(out, "# Service-boundary drill: {}, {verdict}\n", b.case);
    let _ = writeln!(
        out,
        "- Daemon: {}, build {}, epoch {} before and {} after.",
        a.daemon.id, a.daemon.build, b.daemon.epoch, a.daemon.epoch
    );
    let _ = writeln!(
        out,
        "- Before: host {}, daemon {}, cursor {}.",
        stamp(b.taken),
        stamp(b.daemon_now),
        b.cursor
    );
    let _ = writeln!(
        out,
        "- After: host {}, daemon {}, cursor {}.",
        stamp(a.taken),
        stamp(a.daemon_now),
        a.cursor
    );
    let _ = writeln!(
        out,
        "- Host clocks: the wall clock moved {} and the awake clock {}.",
        format_duration(round_seconds(wall)),
        format_duration(round_seconds(awake))
    );
    let _ = writeln!(
        out,
        "- Journal: {} entries between the halves.\n",
        obs.journal.len()
    );
    out.push_str(&table(rows));
    out.push_str("\n## Recurring reads\n\n| Operation | Key | Every | Next before | Runs before | Runs after |\n| --- | --- | --- | --- | --- | --- |\n");

    let after_runs: BTreeMap<&str, i64> = a.reads.iter().map(|r| (r.id.as_str(), r.runs)).collect();
    for r in &b.reads {
        let next = r.next_at.map_or_else(|| "none".to_owned(), stamp);
        let after_count = after_runs.get(r.id.as_str()).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} |",
            r.id,
            r.key,
            format_duration(r.shortest()),
            next,
            r.runs,
            after_count
        );
    }

    out.push_str("\n## What the daemon logged\n\n");
    for l in &obs.log {
        let _ = writeln!(out, "- `{}`", l.text.replace('`', "'"));
    }
    if let Some(after_l) = &a.launchd {
        let before_l = b.launchd.clone().unwrap_or_default();
        let _ = writeln!(
            out,
            "\n## launchd\n\n- Before: {before_l:?}\n- After: {after_l:?}"
        );
    }
    out.push_str("\n## Readiness after\n\n");
    for s in &a.readiness {
        let mark = if s.holds { "✓" } else { "✗" };
        let _ = writeln!(out, "- {mark} {}: {}", s.step, s.detail);
    }
    out
}
