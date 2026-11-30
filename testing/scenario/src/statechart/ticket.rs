//! TicketFlow's rules, over the machines family's lifecycles: the composite create,
//! provision and refresh, their stage children, their cleanup and the delete.

use super::*;

const LIFECYCLES: [&str; 3] = [
    sw_names::MACHINE_CREATE_V1,
    sw_names::MACHINE_PROVISION_V1,
    sw_names::MACHINE_REFRESH_V1,
];
const DELETE: &str = sw_names::MACHINE_DELETE_V1;

fn lifecycles<'a, 'b>(journals: &'b Journals<'a>) -> impl Iterator<Item = &'b Journal<'a>> {
    journals
        .iter()
        .filter(|j| LIFECYCLES.contains(&j.capability()))
        .filter(|j| !j.children().is_empty())
}

fn stage(capability: &str) -> bool {
    capability.starts_with("machine.stage.")
}

fn state_of(journals: &Journals<'_>, id: OperationId) -> Option<TerminalKind> {
    journals
        .get(id)
        .and_then(Journal::result)
        .map(|(_, _, r)| r.state)
}

/// `OrderedStages`: a lifecycle's progress never passes its plan's length or goes back,
/// and each stage is dispatched only once the one before it settled. A child entry that
/// names a stage already dispatched is recovery reattaching it, not a dispatch.
pub(super) fn ordered_stages(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in lifecycles(&journals) {
            let mut last: Option<(u32, u32)> = None;
            let mut previous: Option<OperationId> = None;
            // Recovery records a dispatched child again as it reattaches it by key.
            let mut dispatched = BTreeSet::new();
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Admitted(Admitted::Progress {
                        completed, total, ..
                    }) => {
                        v.saw();
                        let back = last.is_some_and(|(c, t)| *completed < c || *total != t);
                        if completed > total || back {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!("progress {completed}/{total} after {last:?}"),
                            );
                        }
                        last = Some((*completed, *total));
                    }
                    Body::Admitted(Admitted::Child { child }) => {
                        let Some(id) = child.id else { continue };
                        if !stage(child.capability.as_str()) || !dispatched.insert(id) {
                            continue;
                        }
                        if let Some(before) = previous {
                            let settled = journals
                                .get(before)
                                .and_then(Journal::settled)
                                .is_some_and(|s| s.seq < e.seq);
                            if !settled {
                                v.fail(
                                    journals.daemon,
                                    Some(j.id),
                                    Some(e.seq),
                                    format!(
                                        "{} was dispatched before {before} settled",
                                        child.capability
                                    ),
                                );
                            }
                        }
                        previous = Some(id);
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `WorkflowOwnsProvisioning`: a lifecycle dispatches its stages only while it holds
/// the machine's workflow Lease: after it took the Lease and before it settled.
pub(super) fn workflow_owns_provisioning(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in lifecycles(&journals) {
            let mut held = false;
            let mut settled = false;
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Intent(i) if !i.leases.is_empty() => held = true,
                    Body::Admitted(Admitted::Acquire { leases, .. })
                    | Body::Admitted(Admitted::Answer { leases, .. })
                        if !leases.is_empty() =>
                    {
                        held = true;
                    }
                    Body::Settled(_) => settled = true,
                    Body::Admitted(Admitted::Child { child }) if child.id.is_some() => {
                        v.saw();
                        if !held || settled {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!(
                                    "{} was dispatched without the workflow Lease",
                                    child.capability
                                ),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `CompleteBeforeVerification`: a lifecycle succeeds only once every stage it
/// dispatched succeeded and its progress reached its plan's length.
pub(super) fn complete_before_verification(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in lifecycles(&journals) {
            let Some((_, entry, result)) = j.result() else {
                continue;
            };
            if result.state != TerminalKind::Succeeded {
                continue;
            }
            v.saw();
            for child in j.children().iter().filter(|c| stage(c.capability.as_str())) {
                let Some(id) = child.id else { continue };
                let state = state_of(&journals, id);
                if state.is_some_and(|s| s != TerminalKind::Succeeded) {
                    v.fail(
                        journals.daemon,
                        Some(j.id),
                        Some(entry.seq),
                        format!(
                            "succeeded with its stage {} ended {state:?}",
                            child.capability
                        ),
                    );
                }
            }
            let progress = j.record.as_ref().and_then(|r| r.progress.as_ref());
            if let Some(p) = progress
                && p.completed != p.total
            {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    Some(entry.seq),
                    format!("succeeded at progress {}/{}", p.completed, p.total),
                );
            }
        }
    }
}

/// `UseNeedsVerification`: a create or provision that hands over a usable machine ran
/// its plan's selection stage, the repositories or the services, and every stage.
pub(super) fn use_needs_verification(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in lifecycles(&journals) {
            if j.capability() == sw_names::MACHINE_REFRESH_V1 {
                continue;
            }
            let Some((_, entry, result)) = j.result() else {
                continue;
            };
            if result.state != TerminalKind::Succeeded {
                continue;
            }
            v.saw();
            let selected = j.children().iter().any(|c| {
                matches!(
                    c.capability.as_str(),
                    sw_names::MACHINE_STAGE_REPOSITORIES_V1 | sw_names::MACHINE_STAGE_SERVICES_V1
                ) && c
                    .id
                    .and_then(|id| state_of(&journals, id))
                    .is_some_and(|s| s == TerminalKind::Succeeded)
            });
            if !selected {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    Some(entry.seq),
                    "succeeded without a selection stage that succeeded",
                );
            }
        }
    }
}

/// `CancellationPreservesMachine`: a cancelled lifecycle that completed a stage leaves
/// its machine: it dispatches no delete.
pub(super) fn cancellation_preserves(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in lifecycles(&journals) {
            let Some((_, entry, result)) = j.result() else {
                continue;
            };
            if result.state != TerminalKind::Cancelled {
                continue;
            }
            v.saw();
            if let Some(delete) = j
                .children()
                .iter()
                .find(|c| c.capability.as_str() == DELETE)
            {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    Some(entry.seq),
                    format!(
                        "a cancelled lifecycle dispatched {:?} ({DELETE})",
                        delete.id
                    ),
                );
            }
        }
    }
}

/// `SuccessfulCleanupStops`: a cancelled lifecycle whose cleanup stop succeeded names
/// its machine stopped.
pub(super) fn successful_cleanup_stops(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in lifecycles(&journals) {
            let Some((_, entry, result)) = j.result() else {
                continue;
            };
            if result.state != TerminalKind::Cancelled {
                continue;
            }
            let cleanup = j
                .children()
                .into_iter()
                .find(|c| c.key.as_str() == sw_kernel::CLEANUP_KEY);
            let Some(id) = cleanup.and_then(|c| c.id) else {
                continue;
            };
            if state_of(&journals, id) != Some(TerminalKind::Succeeded) {
                continue;
            }
            v.saw();
            let stopped = result
                .output
                .get("machine")
                .and_then(|m| m.get("cleanup"))
                .and_then(|c| c.get("state"))
                .and_then(Value::as_str)
                == Some("stopped");
            if !stopped {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    Some(entry.seq),
                    "its cleanup stop succeeded, and its result does not name the machine stopped",
                );
            }
        }
    }
}

/// `DeletionIsExplicit`: a machine is deleted only by a person's or an agent's own
/// delete, or by the compensation an undo of its create names, never as part of a
/// lifecycle.
pub(super) fn deletion_is_explicit(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        let compensations: BTreeSet<OperationId> = journals
            .iter()
            .flat_map(|j| j.entries.iter())
            .filter_map(|(_, e)| match &e.body {
                Body::Admitted(Admitted::Undo {
                    compensation: Some(id),
                    ..
                }) => Some(*id),
                _ => None,
            })
            .collect();
        for j in journals.iter().filter(|j| j.capability() == DELETE) {
            let Some(intent) = j.intent() else { continue };
            v.saw();
            let parent = intent.parent.and_then(|p| journals.get(p));
            let in_lifecycle = parent.is_some_and(|p| LIFECYCLES.contains(&p.capability()));
            let explicit = intent.parent.is_none() || compensations.contains(&j.id);
            if in_lifecycle || !explicit {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    j.entries.first().map(|(_, e)| e.seq),
                    format!(
                        "a delete under {:?} that no person, agent or undo asked for",
                        intent.parent
                    ),
                );
            }
        }
    }
}
