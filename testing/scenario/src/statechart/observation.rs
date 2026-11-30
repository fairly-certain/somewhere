//! ObservationFlow's rules, over every read of a source and every keyed-latest View page.

use super::*;

/// Whether the journal is a read whose results a View folds.
fn observes(j: &Journal<'_>) -> bool {
    j.intent()
        .is_some_and(|i| i.effect == EffectClass::RepeatableRead)
        && j.entries.iter().any(|(_, e)| {
            matches!(&e.body, Body::Published(p) if p.views.iter().any(|view| view != "operation"))
        })
}

/// `UnavailableIsNotEmpty`: a read that failed is never a complete, empty source: its
/// result claims no completeness and carries no rows, and no View reports an
/// unavailable source complete.
pub(super) fn unavailable_is_not_empty(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter().filter(|j| observes(j)) {
            for (_, e) in &j.entries {
                let Body::Result(r) = &e.body else { continue };
                if r.state == TerminalKind::Succeeded {
                    continue;
                }
                v.saw();
                let complete = r.output.get("complete") == Some(&Value::Bool(true));
                let rows = r.output.values().any(Value::is_array);
                if complete || rows {
                    v.fail(
                        journals.daemon,
                        Some(j.id),
                        Some(e.seq),
                        "a failed read claims a complete source or carries rows",
                    );
                }
            }
        }
    }
    for page in input.pages {
        for c in &page.current.coverage {
            if c.status == CoverageStatus::Unavailable {
                v.saw();
            }
            if c.status == CoverageStatus::Unavailable && c.complete {
                v.fail(
                    &page.daemon,
                    None,
                    None,
                    format!(
                        "the {} View reports unavailable {} complete",
                        page.current.view, c.source
                    ),
                );
            }
        }
    }
}

/// The keys of `page`'s rows from `source`.
fn keys<'p>(page: &'p ViewPage, source: &str) -> BTreeSet<&'p str> {
    page.rows
        .iter()
        .filter(|r| r.get("source").and_then(Value::as_str) == Some(source))
        .filter_map(|r| r.get("key").and_then(Value::as_str))
        .collect()
}

/// `FailedReadKeepsRows`: a source whose last read failed or was incomplete keeps every
/// row it showed before.
pub(super) fn failed_read_keeps_rows(input: &Input<'_>, v: &mut Out<'_>) {
    for page in input.pages {
        let Some(previous) = &page.previous else {
            continue;
        };
        for c in &page.current.coverage {
            if c.status == CoverageStatus::Checked && c.complete {
                continue;
            }
            v.saw();
            let now = keys(&page.current, &c.source);
            for key in keys(previous, &c.source) {
                if !now.contains(key) && page.current.omissions.rows == 0 {
                    v.fail(
                        &page.daemon,
                        None,
                        None,
                        format!(
                            "the {} View dropped {key} while {} was {:?} and {}",
                            page.current.view,
                            c.source,
                            c.status,
                            if c.complete { "complete" } else { "incomplete" }
                        ),
                    );
                }
            }
        }
    }
}

/// `CompleteReadReplacesRows`: in a View whose fold replaces a source's rows, every row
/// of a source whose last read was checked and complete came from that read, or from a
/// write after it.
pub(super) fn complete_read_replaces(input: &Input<'_>, v: &mut Out<'_>) {
    for page in input.pages.iter().filter(|p| p.replaces) {
        for c in &page.current.coverage {
            if c.status != CoverageStatus::Checked || !c.complete {
                continue;
            }
            let Some(read) = c.received_at else { continue };
            v.saw();
            for row in &page.current.rows {
                if row.get("source").and_then(Value::as_str) != Some(c.source.as_str()) {
                    continue;
                }
                let at = row
                    .get("received_at")
                    .and_then(Value::as_str)
                    .and_then(|t| t.parse::<Timestamp>().ok());
                if at.is_none_or(|at| at < read) {
                    v.fail(
                        &page.daemon,
                        None,
                        None,
                        format!(
                            "the {} View keeps {} from before {}'s complete read at {read}",
                            page.current.view,
                            row.get("key").and_then(Value::as_str).unwrap_or_default(),
                            c.source
                        ),
                    );
                }
            }
        }
    }
}

/// The notifications View's pages.
fn notifications<'a>(input: &'a Input<'_>) -> impl Iterator<Item = (&'a str, &'a Value)> {
    input
        .pages
        .iter()
        .filter(|p| p.current.view == sw_kernel::notify::VIEW)
        .flat_map(|p| p.current.rows.iter().map(|r| (p.daemon.as_str(), r)))
        .filter(|(_, r)| r.get("alert") == Some(&Value::Bool(true)))
}

/// `FirstReadingDoesNotNotify`: an alert always has a reading before it: the first
/// reading of a subject never notifies.
pub(super) fn first_reading_quiet(input: &Input<'_>, v: &mut Out<'_>) {
    for (daemon, row) in notifications(input) {
        v.saw();
        if row.get("previous").is_none_or(Value::is_null) {
            v.fail(
                daemon,
                None,
                None,
                format!(
                    "{} alerted on its first reading",
                    row.get("subject")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                ),
            );
        }
    }
}

/// `NotificationNeedsChange`: an alert names a change: its current reading differs from
/// the previous one.
pub(super) fn notification_needs_change(input: &Input<'_>, v: &mut Out<'_>) {
    for (daemon, row) in notifications(input) {
        v.saw();
        let mut current = row.get("current").cloned().unwrap_or_default();
        if let Value::Object(members) = &mut current {
            members.remove("observed_at");
        }
        let changes = row.get("changes").and_then(Value::as_u64).unwrap_or(0);
        if changes == 0 || row.get("previous") == Some(&current) {
            v.fail(
                daemon,
                None,
                None,
                format!(
                    "{} alerted with no change",
                    row.get("subject")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                ),
            );
        }
    }
}

/// `SourceBudgetRespected`: a read the empty source budget delayed runs no earlier than
/// the instant it was delayed to, whatever triggers arrive meanwhile, and only an empty
/// budget delays a read.
pub(super) fn source_budget_respected(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            let mut delayed: Option<Timestamp> = None;
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Admitted(Admitted::NextRead {
                        at,
                        cause,
                        delayed_seconds,
                    }) => {
                        if *delayed_seconds > 0 && *cause != ReadCause::BudgetEmpty {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!("a read was delayed {delayed_seconds} s for {cause:?}, not an empty budget"),
                            );
                        }
                        delayed = (*cause == ReadCause::BudgetEmpty).then_some(*at);
                    }
                    Body::EffectBegun(_) => {
                        if delayed.is_some() {
                            v.saw();
                        }
                        if let Some(at) = delayed
                            && e.at < at
                        {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!(
                                    "a read began at {} before its budget's delay to {at}",
                                    e.at
                                ),
                            );
                        }
                        delayed = None;
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `TriggerDoesNotClaimRead`: a trigger only makes a read due: every result of a
/// recurring read follows a read of its own since the result before. A result a
/// compaction kept, whose read it replaced, counts among the resnapshot's runs.
pub(super) fn trigger_does_not_claim(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            if !recurring_read(j) {
                continue;
            }
            let compacted = j
                .entries
                .iter()
                .filter_map(|(_, e)| match &e.body {
                    Body::Resnapshot(r) => r.replaced.map(|r| r.through),
                    _ => None,
                })
                .max();
            let mut read = false;
            for (_, e) in &j.entries {
                match &e.body {
                    Body::EffectBegun(_) => read = true,
                    Body::Result(_) if compacted.is_some_and(|c| e.seq <= c) => read = false,
                    // A cancel's or an abandon's result reads nothing.
                    Body::Result(r) if r.state != TerminalKind::Succeeded => read = false,
                    Body::Result(_) => {
                        v.saw();
                        if !read {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                "a recurring read recorded a result with no read of its own",
                            );
                        }
                        read = false;
                    }
                    _ => {}
                }
            }
        }
    }
}
