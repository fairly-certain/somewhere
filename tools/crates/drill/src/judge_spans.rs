//! Away-span extraction, compaction-gap checks, and per-read due evaluation for `boundary-drill`.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};

use crate::types::{
    Away, COMPACT_CAPABILITY, Entry, LogLine, Observation, PROMPT, Read, SLACK, WAKE_SLACK,
    format_duration, round_seconds, stamp,
};

/// Returns entries whose timestamps record when they were written (excluding `next-read`).
fn recorded(entries: &[Entry]) -> Vec<&Entry> {
    let mut out: Vec<&Entry> = entries.iter().filter(|e| !e.next_read()).collect();
    out.sort_by_key(|e| e.seq);
    out
}

/// Returns the longest `daemon.woke` duration logged, if any.
pub(crate) fn woke(log: &[LogLine]) -> Option<SignedDuration> {
    let mut longest: Option<SignedDuration> = None;
    for l in log {
        if l.event != "daemon.woke" {
            continue;
        }
        if let Some(secs) = l.fields.get("seconds").and_then(|v| v.parse::<i64>().ok()) {
            let d = SignedDuration::from_secs(secs);
            if longest.is_none_or(|cur| d > cur) {
                longest = Some(d);
            }
        }
    }
    longest
}

/// Finds the single span during which the daemon could not run from its journal and log.
pub fn away_of(obs: &Observation) -> Away {
    let entries = recorded(&obs.journal);
    if !obs.before.case.stops() {
        let Some(span) = woke(&obs.log) else {
            return Away {
                why: "the daemon logged no daemon.woke".to_owned(),
                ..Away::default()
            };
        };
        let mut prev = obs.before.daemon_now;
        for e in entries {
            if e.at.duration_since(prev) >= span - SLACK {
                return Away {
                    from: prev,
                    to: e.at,
                    span,
                    found: true,
                    why: String::new(),
                };
            }
            if e.at > prev {
                prev = e.at;
            }
        }
        return Away {
            span,
            why: format!(
                "daemon.woke names {} asleep, and no gap that long is in the journal",
                format_duration(span)
            ),
            ..Away::default()
        };
    }

    let mut away = Away {
        why: "the journal holds no entry after the before half".to_owned(),
        ..Away::default()
    };
    let mut prev = obs.before.daemon_now;
    for e in entries {
        let gap = e.at.duration_since(prev);
        if gap > away.span {
            away = Away {
                from: prev,
                to: e.at,
                span: gap,
                found: true,
                why: String::new(),
            };
        }
        if e.at > prev {
            prev = e.at;
        }
    }
    away
}

/// Lists every span the daemon could not run (splitting multi-nap sleeps when on host clock).
pub fn spans_of(obs: &Observation) -> Vec<Away> {
    if !obs.before.case.stops() && obs.before.own_clock() {
        let mut spans = Vec::new();
        for l in &obs.log {
            if l.event != "daemon.woke" {
                continue;
            }
            let Some(at) = l.at else {
                continue;
            };
            let Some(secs) = l.fields.get("seconds").and_then(|v| v.parse::<i64>().ok()) else {
                continue;
            };
            if secs <= 0 {
                continue;
            }
            let span = SignedDuration::from_secs(secs);
            let from = at
                .checked_add(WAKE_SLACK)
                .and_then(|t| t.checked_sub(span))
                .unwrap_or(at);
            let to = at.checked_sub(WAKE_SLACK).unwrap_or(at);
            spans.push(Away {
                from,
                to,
                span,
                found: true,
                why: String::new(),
            });
        }
        if !spans.is_empty() {
            return spans;
        }
    }
    vec![away_of(obs)]
}

/// Reports runs that log compaction removed from what the drill judges.
pub fn unread(obs: &Observation, away: &Away) -> Vec<String> {
    let mut missing = Vec::new();
    if obs.before.case.stops() {
        for r in &obs.before.reads {
            if r.capability != COMPACT_CAPABILITY {
                continue;
            }
            for e in &obs.journal {
                let cutoff = away.to.checked_add(PROMPT).unwrap_or(away.to);
                if e.operation == r.id && e.result() && away.found && e.at > cutoff {
                    let delta = round_seconds(e.at.duration_since(away.to));
                    missing.push(format!(
                        "the compaction ran at {}, {} after the return",
                        stamp(e.at),
                        format_duration(delta)
                    ));
                }
            }
        }
        return missing;
    }

    let mut results: BTreeMap<&str, i64> = BTreeMap::new();
    for e in &obs.journal {
        if e.result() {
            *results.entry(e.operation.as_str()).or_insert(0) += 1;
        }
    }
    let after: BTreeMap<&str, &Read> = obs.after.reads.iter().map(|r| (r.id.as_str(), r)).collect();
    for r in &obs.before.reads {
        let Some(a) = after.get(r.id.as_str()) else {
            continue;
        };
        let ran = a.runs - r.runs;
        let held = results.get(r.id.as_str()).copied().unwrap_or(0);
        if held < ran {
            missing.push(format!("{} holds {held} of {ran} runs", r.key));
        }
    }
    missing
}

/// How one recurring read fared across one away span.
#[derive(Debug, Clone)]
pub struct Due<'a> {
    /// Recurring read descriptor.
    pub read: &'a Read,
    /// When the read fell due.
    pub due_at: Option<Timestamp>,
    /// Whether it fell due before the daemon returned.
    pub ran: bool,
    /// Results written while away.
    pub while_away: i64,
    /// First result written after return.
    pub first: Option<&'a Entry>,
    /// When the run ending in `first` began.
    pub began: Option<Timestamp>,
    /// Count of runs within one shortest interval of `first`.
    pub within: i64,
    /// Scheduled timestamp of the next run after `first`.
    pub next: Option<Timestamp>,
}

impl Due<'_> {
    pub(crate) fn judge(&self, away: &Away) -> (bool, String) {
        let late = match self.first {
            Some(first) => {
                let start = self.began.unwrap_or(first.at);
                let delta = start.duration_since(away.to);
                if delta > SignedDuration::ZERO {
                    delta
                } else {
                    SignedDuration::ZERO
                }
            }
            None => SignedDuration::ZERO,
        };
        let due_str = self.due_at.map_or_else(|| "never".to_owned(), stamp);
        if self.while_away > 0 {
            return (
                false,
                format!("{} results while the daemon was away", self.while_away),
            );
        }
        let Some(first) = self.first else {
            return (
                false,
                format!("due {due_str}, and no result after {}", stamp(away.to)),
            );
        };
        if late > PROMPT {
            return (
                false,
                format!(
                    "due {due_str}, first ran {} after the return, past {}: one interval late",
                    format_duration(round_seconds(late)),
                    format_duration(PROMPT)
                ),
            );
        }
        if self.within != 1 {
            return (
                false,
                format!(
                    "ran {} times within {} of its first run on return",
                    self.within,
                    format_duration(self.read.shortest())
                ),
            );
        }
        let Some(next) = self.next else {
            return (
                false,
                format!("ran {}, and no next read is scheduled", stamp(first.at)),
            );
        };
        let one_sec = SignedDuration::from_secs(1);
        let earliest = first
            .at
            .checked_add(self.read.shortest() - one_sec)
            .unwrap_or(first.at);
        let latest_ok = first
            .at
            .checked_add(self.read.longest() + one_sec)
            .unwrap_or(first.at);
        if next < earliest || next > latest_ok {
            return (
                false,
                format!(
                    "ran {}, next due {}: not one interval ({} to {}) after the run",
                    stamp(first.at),
                    stamp(next),
                    format_duration(self.read.shortest()),
                    format_duration(self.read.longest())
                ),
            );
        }
        (
            true,
            format!(
                "due {due_str}, ran once {} after the return at {}, next due {}",
                format_duration(round_seconds(late)),
                stamp(first.at),
                stamp(next)
            ),
        )
    }
}

/// Evaluates every read held before against the journal for `away`.
pub fn dues_of<'a>(obs: &'a Observation, away: &Away) -> Vec<Due<'a>> {
    let mut dues = Vec::with_capacity(obs.before.reads.len());
    for r in &obs.before.reads {
        let mut due_at = r.next_at;
        let mut results: Vec<&Entry> = Vec::new();
        let mut latest: Option<Timestamp> = None;
        let mut triggered = false;
        for e in &obs.journal {
            if e.operation != r.id {
                continue;
            }
            if e.kind == "admitted" && (e.intent == "trigger" || e.intent == "event") {
                triggered = e.intent == "trigger";
            }
            if e.result() && triggered {
                latest = Some(e.at);
            } else if e.result() {
                latest = Some(e.at);
                results.push(e);
            } else if e.next_read() && latest.is_none_or(|t| t <= away.from) {
                due_at = Some(e.at);
            }
        }
        let ran = due_at.is_some_and(|t| t <= away.to);
        let mut while_away = 0i64;
        let mut first: Option<&Entry> = None;
        for e in &results {
            if e.at > away.from && e.at < away.to {
                while_away += 1;
            } else if e.at >= away.to && first.is_none() {
                first = Some(e);
            }
        }
        let mut began = None;
        let mut within = 0i64;
        let mut next = None;
        if let Some(first_entry) = first {
            for e in &obs.journal {
                if e.operation == r.id && e.kind == "effect_begun" && first_entry.later(e) {
                    began = Some(e.at);
                }
            }
            let limit = first_entry
                .at
                .checked_add(r.shortest())
                .unwrap_or(first_entry.at);
            for e in &results {
                if e.at >= away.to && e.at < limit {
                    within += 1;
                }
            }
            for e in &obs.journal {
                if e.operation == r.id && e.next_read() && e.later(first_entry) {
                    next = Some(e.at);
                    break;
                }
            }
        }
        dues.push(Due {
            read: r,
            due_at,
            ran,
            while_away,
            first,
            began,
            within,
            next,
        });
    }
    dues
}
