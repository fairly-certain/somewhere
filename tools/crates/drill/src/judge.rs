//! Judging rules comparing a `before`/`after` observation against the service boundary.

use std::collections::BTreeMap;

use jiff::SignedDuration;

#[cfg(test)]
pub(crate) use crate::judge_spans::woke;
pub use crate::judge_spans::{Due, away_of, dues_of, spans_of, unread};
use crate::types::{
    Agent, Away, Launchd, Observation, PROMPT, Read, Row, SLACK, Verdict, format_duration,
    round_seconds, stamp,
};

/// Evaluates the full verdict table for an [`Observation`].
pub fn judge(obs: &Observation) -> Vec<Row> {
    let (b, a) = (&obs.before, &obs.after);
    let mut rows = Vec::new();
    let add = |rows: &mut Vec<Row>, check: String, ok: bool, detail: String| {
        rows.push(Row {
            check,
            verdict: if ok { Verdict::Pass } else { Verdict::Fail },
            detail,
        });
    };
    let skip = |rows: &mut Vec<Row>, check: String, detail: String| {
        rows.push(Row {
            check,
            verdict: Verdict::NotJudged,
            detail,
        });
    };

    add(
        &mut rows,
        "the same daemon".to_owned(),
        b.daemon.id == a.daemon.id && !b.daemon.id.is_empty(),
        format!("{} before, {} after", b.daemon.id, a.daemon.id),
    );
    if b.case.stops() {
        add(
            &mut rows,
            "the daemon came back at a new epoch".to_owned(),
            a.daemon.epoch > b.daemon.epoch,
            format!("epoch {} before, {} after", b.daemon.epoch, a.daemon.epoch),
        );
    } else {
        add(
            &mut rows,
            "the process stayed through the sleep".to_owned(),
            a.daemon.epoch == b.daemon.epoch,
            format!("epoch {} before, {} after", b.daemon.epoch, a.daemon.epoch),
        );
    }
    add(
        &mut rows,
        "no client held a stream before".to_owned(),
        b.load.streams == 0 && b.load.detached == 0,
        format!(
            "{} event streams, {} detached exchanges",
            b.load.streams, b.load.detached
        ),
    );

    let spans = spans_of(obs);
    let away = if spans.len() > 1 {
        let total = spans
            .iter()
            .fold(SignedDuration::ZERO, |acc, s| acc + s.span);
        Away {
            from: spans[0].from,
            to: spans[spans.len() - 1].to,
            span: total,
            found: true,
            why: String::new(),
        }
    } else {
        spans[0].clone()
    };

    let missing = unread(obs, &away);
    let gap = if obs.journal_gap.is_empty() && !missing.is_empty() {
        format!(
            "a compaction deleted runs the drill judges: {}",
            missing.join("; ")
        )
    } else {
        obs.journal_gap.clone()
    };
    let gap_detail = if gap.is_empty() {
        format!(
            "{} entries of {} reads between {} and {}",
            obs.journal.len(),
            b.reads.len(),
            b.cursor,
            a.cursor
        )
    } else {
        gap.clone()
    };
    add(
        &mut rows,
        "the reads' journals were read whole".to_owned(),
        gap.is_empty(),
        gap_detail,
    );

    if b.case.stops() {
        let detail = if away.why.is_empty() {
            format!(
                "from {} to {}, {}",
                stamp(away.from),
                stamp(away.to),
                format_duration(round_seconds(away.span))
            )
        } else {
            away.why.clone()
        };
        add(
            &mut rows,
            "the daemon was away".to_owned(),
            away.found,
            detail,
        );
        let epoch_str = a.daemon.epoch.to_string();
        let opened = obs.log.iter().any(|l| {
            l.event == "daemon.opened"
                && l.fields.get("epoch").map(String::as_str) == Some(epoch_str.as_str())
        });
        add(
            &mut rows,
            "daemon.opened logged at the new epoch".to_owned(),
            opened,
            format!("epoch {}", a.daemon.epoch),
        );
    } else {
        let detail = if !away.why.is_empty() {
            away.why.clone()
        } else if spans.len() > 1 {
            format!(
                "{} asleep in {} naps between {} and {}",
                format_duration(away.span),
                spans.len(),
                stamp(away.from),
                stamp(away.to)
            )
        } else {
            format!(
                "{} asleep, from {} to {}",
                format_duration(away.span),
                stamp(away.from),
                stamp(away.to)
            )
        };
        add(
            &mut rows,
            "daemon.woke logged the sleep".to_owned(),
            away.found,
            detail,
        );
        if b.own_clock() && a.own_clock() {
            let wall = a.taken.duration_since(b.taken);
            let awake = SignedDuration::from_nanos(i64::wrapping_sub(a.awake_ns, b.awake_ns));
            add(
                &mut rows,
                "the host slept as long".to_owned(),
                wall - awake >= away.span - SLACK,
                format!(
                    "the wall clock moved {} and the awake clock {}",
                    format_duration(round_seconds(wall)),
                    format_duration(round_seconds(awake))
                ),
            );
        } else {
            skip(
                &mut rows,
                "the host slept as long".to_owned(),
                "the daemon runs on its own clock, a harness's: the host did not sleep".to_owned(),
            );
        }
    }

    if !away.found {
        return rows;
    }
    if !gap.is_empty() {
        skip(
            &mut rows,
            "ran once on return".to_owned(),
            "the journal between the halves is not whole".to_owned(),
        );
        return rows;
    }

    struct Fared<'a> {
        read: &'a Read,
        due: usize,
        failed: usize,
        detail: String,
        pass: String,
    }
    let mut order: Vec<&str> = Vec::new();
    let mut reads: BTreeMap<&str, Fared<'_>> = BTreeMap::new();
    for (n, span) in spans.iter().enumerate() {
        for d in dues_of(obs, span) {
            if !d.ran {
                continue;
            }
            let entry = reads.entry(d.read.id.as_str()).or_insert_with(|| {
                order.push(d.read.id.as_str());
                Fared {
                    read: d.read,
                    due: 0,
                    failed: 0,
                    detail: String::new(),
                    pass: String::new(),
                }
            });
            entry.due += 1;
            let (ok, detail) = d.judge(span);
            if ok {
                entry.pass = detail;
            } else if entry.failed == 0 {
                entry.failed = n + 1;
                entry.detail = detail;
            }
        }
    }

    let mut due_count = 0usize;
    let mut mine = false;
    for id in order {
        let f = &reads[id];
        due_count += 1;
        mine = mine || f.read.mine;
        let name = if f.read.mine {
            format!("{} (the drill's due wait)", f.read.key)
        } else {
            f.read.key.clone()
        };
        let check = format!("ran once on return: {name}");
        if f.failed > 0 && spans.len() > 1 {
            add(
                &mut rows,
                check,
                false,
                format!("nap {} of {}: {}", f.failed, spans.len(), f.detail),
            );
        } else if f.failed > 0 {
            add(&mut rows, check, false, f.detail.clone());
        } else if spans.len() > 1 {
            add(
                &mut rows,
                check,
                true,
                format!(
                    "due in {} of {} naps, and ran once on each return. The last: {}",
                    f.due,
                    spans.len(),
                    f.pass
                ),
            );
        } else {
            add(&mut rows, check, true, f.pass.clone());
        }
    }

    if spans.len() > 1 {
        add(
            &mut rows,
            "a read fell due while away".to_owned(),
            due_count > 0,
            format!(
                "{due_count} reads fell due across {} naps, the drill's due wait among them: {mine}",
                spans.len()
            ),
        );
    } else {
        add(
            &mut rows,
            "a read fell due while away".to_owned(),
            due_count > 0 && mine,
            format!("{due_count} reads fell due, the drill's due wait among them: {mine}"),
        );
    }

    if b.case.stops() {
        let mut latest = 0i64;
        for l in &obs.log {
            if l.event == "daemon.overdue"
                && let Some(secs) = l
                    .fields
                    .get("latest_seconds")
                    .and_then(|v| v.parse::<i64>().ok())
                && secs > latest
            {
                latest = secs;
            }
        }
        if away.span > PROMPT + SLACK {
            add(
                &mut rows,
                "daemon.overdue logged on return".to_owned(),
                latest > 0,
                format!("latest {latest} s late"),
            );
        } else {
            skip(
                &mut rows,
                "daemon.overdue logged on return".to_owned(),
                "away too briefly for a wake to be overdue".to_owned(),
            );
        }
    }

    let restarts: BTreeMap<&str, i64> = b
        .reads
        .iter()
        .map(|r| (r.id.as_str(), r.restarts))
        .collect();
    let mut counted = Vec::new();
    for r in &a.reads {
        if let Some(&before_r) = restarts.get(r.id.as_str())
            && r.restarts != before_r
        {
            counted.push(format!("{} {before_r} to {}", r.key, r.restarts));
        }
    }
    let restart_detail = if counted.is_empty() {
        format!("{} reads compared", restarts.len())
    } else {
        format!("[{}]", counted.join(" "))
    };
    add(
        &mut rows,
        "no restart counted".to_owned(),
        counted.is_empty(),
        restart_detail,
    );

    for p in &b.pending {
        let now = a.pending.iter().find(|cand| cand.operation == p.operation);
        let check = format!("a pending lookup kept its budget: {}", p.resource);
        match now {
            None => skip(&mut rows, check, "it settled while away".to_owned()),
            Some(_) if b.case.stops() => skip(
                &mut rows,
                check,
                "time while forged was stopped counts as awake".to_owned(),
            ),
            Some(cand) => {
                let moved = cand.budget_ends.duration_since(p.budget_ends);
                add(
                    &mut rows,
                    check,
                    moved >= away.span - PROMPT,
                    format!(
                        "its budget's end moved {} for {} asleep",
                        format_duration(round_seconds(moved)),
                        format_duration(away.span)
                    ),
                );
            }
        }
    }

    if b.case.stops() {
        rows.extend(launchd_rows(obs));
    }
    rows
}

/// Judges the launchd agent and the readiness service step against each other.
pub fn launchd_rows(obs: &Observation) -> Vec<Row> {
    if let Err(why) = Launchd::serves(
        obs.after.launchd.as_ref(),
        &obs.after.socket,
        &obs.after.daemon.log,
    ) {
        let detail = format!("not judged: this daemon is not the service's job: {why}");
        return vec![
            Row {
                check: "launchd ran the agent again at login".to_owned(),
                verdict: Verdict::NotJudged,
                detail: detail.clone(),
            },
            Row {
                check: "forged ran before any client connected".to_owned(),
                verdict: Verdict::NotJudged,
                detail: detail.clone(),
            },
            Row {
                check: "readiness named the service accurately".to_owned(),
                verdict: Verdict::NotJudged,
                detail,
            },
        ];
    }

    let Some(l) = obs.after.launchd.as_ref() else {
        return Vec::new();
    };
    let ok = l.agent != Agent::Unloaded && !l.disabled;
    let mut rows = vec![Row {
        check: "launchd ran the agent again at login".to_owned(),
        verdict: if ok { Verdict::Pass } else { Verdict::Fail },
        detail: format!(
            "{}, state {}, runs {}, disabled {}, reason {}",
            l.agent, l.state, l.runs, l.disabled, l.immediate_reason
        ),
    }];

    match obs.unconnected.as_ref() {
        None => rows.push(Row {
            check: "forged ran before any client connected".to_owned(),
            verdict: Verdict::NotJudged,
            detail: "launchd was not read before the drill connected".to_owned(),
        }),
        Some(u) if u.agent == Agent::Running => rows.push(Row {
            check: "forged ran before any client connected".to_owned(),
            verdict: Verdict::Pass,
            detail: format!("pid {}, reason {}", u.pid, u.immediate_reason),
        }),
        Some(u) => rows.push(Row {
            check: "forged ran before any client connected".to_owned(),
            verdict: Verdict::Fail,
            detail: format!(
                "the agent was {} before the drill connected: the login did not start forged, so its socket would have",
                u.agent
            ),
        }),
    }

    for s in &obs.after.readiness {
        if s.step != "service boundary" {
            continue;
        }
        rows.push(Row {
            check: "readiness named the service accurately".to_owned(),
            verdict: if s.holds == ok {
                Verdict::Pass
            } else {
                Verdict::Fail
            },
            detail: format!("holds {}: {}", s.holds, s.detail),
        });
    }
    rows
}

/// Returns true when no row has [`Verdict::Fail`].
pub fn passed(rows: &[Row]) -> bool {
    rows.iter().all(|r| r.verdict != Verdict::Fail)
}
