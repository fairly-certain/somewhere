//! The ownership design's predicates (O4): the owners the records name, and the ownership
//! View's row of each live owner's resource (durability, ownership ledger).

use std::collections::BTreeMap;

use serde_json::Value;

use super::{Out, Read};
use crate::entry::{Admitted, Body, Entry};
use crate::id::OperationId;
use crate::kernel::{Kernel, ViewRequest};
use crate::lease::{Mode, ResourceKind};
use crate::operation::Operation;

/// Whether an Operation took its Leases: its intent recorded some, or a later acquire or
/// answer entry did.
fn took_leases(journal: &[Entry]) -> bool {
    journal.iter().any(|e| {
        if let Body::Intent(i) = &e.body {
            return !i.leases.is_empty();
        }
        if let Body::Admitted(Admitted::Acquire { leases, .. } | Admitted::Answer { leases, .. }) =
            &e.body
        {
            return !leases.is_empty();
        }
        false
    })
}

/// The ownership View's rows at the rest check's instant, or why it cannot be read.
fn ownership_rows(read: &Read<'_>) -> Option<Result<Vec<serde_json::Value>, String>> {
    let rest = read.rest.as_ref()?;
    let request = ViewRequest {
        view: crate::ledger::VIEW.to_owned(),
        operation: None,
        budget: crate::fold::Budget {
            rows: Some(10_000),
            bytes: Some(64 << 20),
        },
        offset: 0,
        principal: None,
        delegation: None,
        arguments: Default::default(),
        context: Default::default(),
    };
    Some(
        read.kernel
            .view(request, rest.now)
            .map(|page| page.rows)
            .map_err(|refusal| refusal.to_string()),
    )
}

/// Each live owner that holds its resource in owner mode, with the resource.
fn holding_owners(kernel: &Kernel) -> impl Iterator<Item = (&Operation, &str)> {
    kernel
        .operations()
        .filter(|r| r.capability.as_str() == crate::owner::OWN && !r.settled())
        .filter_map(move |owner| {
            let resource = owner
                .arguments
                .get("id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let holds = kernel
                .leases()
                .holder(ResourceKind::Resource, resource)
                .is_some_and(|l| l.holder == owner.id && l.mode == Mode::Owner);
            holds.then_some((owner, resource))
        })
}

/// `accepted_work_has_one_owner`: the owners the records name, and the ownership View's row of
/// each live owner's resource (durability, ownership ledger).
pub(super) fn accepted_work_has_one_owner(read: &Read<'_>, out: &mut Out<'_>) {
    let kernel = read.kernel;
    let is_owner = |id: OperationId| {
        kernel
            .operation(id)
            .is_some_and(|r| r.capability.as_str() == crate::owner::OWN)
    };
    let mut owners: BTreeMap<String, OperationId> = BTreeMap::new();
    for record in kernel.operations() {
        if let Some(owner) = record.owner
            && !is_owner(owner)
        {
            out.fail(format!(
                "{} names {owner} as its owner, which is not an owner Operation",
                record.id
            ));
        }
        let owned = kernel
            .registry()
            .get(&record.capability)
            .is_some_and(|d| d.leases.iter().any(|l| l.owned));
        if owned && record.owner.is_none() && took_leases(read.journal(record.id)) {
            out.fail(format!(
                "{} ({}) took an owned Lease and names no owner",
                record.id, record.capability
            ));
        }
        if record.capability.as_str() != crate::owner::OWN || record.settled() {
            continue;
        }
        let Some(resource) = record
            .arguments
            .get("id")
            .and_then(serde_json::Value::as_str)
        else {
            out.fail(format!("owner {} names no resource", record.id));
            continue;
        };
        // The owner names the resource as the daemon's Views do: no other spelling of the
        // same machine, bare or qualified, is in the resource fold (finding F44).
        if let Some((spelled, _)) = kernel.resources().find(|(name, _)| {
            *name != resource
                && (name.ends_with(&format!("/{resource}"))
                    || resource.ends_with(&format!("/{name}")))
        }) {
            out.fail(format!(
                "owner {} holds {resource}, and the daemon's Views name the same resource {spelled}",
                record.id
            ));
        }
        if let Some(other) = owners.insert(resource.to_owned(), record.id) {
            out.fail(format!(
                "{resource} has two owners: {other} and {}",
                record.id
            ));
        }
        let holds = kernel
            .leases()
            .holder(ResourceKind::Resource, resource)
            .is_some_and(|l| l.holder == record.id && l.mode == Mode::Owner);
        if !holds {
            out.fail(format!(
                "owner {} does not hold {resource} in owner mode",
                record.id
            ));
        }
    }
    for lease in kernel.leases().all() {
        let Some(under) = lease.under else {
            continue;
        };
        let held = kernel
            .leases()
            .find(under.lease)
            .is_some_and(|o| o.mode == Mode::Owner && is_owner(o.holder));
        if !held {
            out.fail(format!(
                "sub-Lease {} on {} is under {}, which no owner holds",
                lease.id, lease.resource, under.lease
            ));
        }
    }
    // The ownership ledger names what the journal holds: each live owner's resource has a row
    // naming that owner, the state its owned work last confirmed and its last sealed
    // checkpoint with its age.
    let rows = match ownership_rows(read) {
        None => return,
        Some(Ok(rows)) => rows,
        Some(Err(refusal)) => {
            out.fail(format!("the ownership View cannot be read: {refusal}"));
            return;
        }
    };
    for (owner, resource) in holding_owners(kernel) {
        let Some(row) = rows
            .iter()
            .find(|r| r["resource"].as_str() == Some(resource) && !r["owner"].is_null())
        else {
            out.fail(format!(
                "{} owns {resource}, which the ownership View does not list",
                owner.id
            ));
            continue;
        };
        if row.pointer("/owner/operation").and_then(Value::as_str)
            != Some(owner.id.to_string().as_str())
            || row
                .pointer("/checkpoint/state")
                .and_then(Value::as_str)
                .is_none()
        {
            out.fail(format!("the ownership View's row of {resource} does not name its owner {} and a checkpoint: {row}", owner.id));
        }
        let sealed = kernel.checkpoint(resource);
        let checkpoint = &row["checkpoint"];
        let named = match sealed {
            Some(sealed) => {
                checkpoint["state"] == "sealed"
                    && checkpoint["operation"].as_str()
                        == Some(sealed.checkpoint.to_string().as_str())
                    && checkpoint["age_seconds"].as_i64().is_some_and(|a| a >= 0)
            }
            None => checkpoint["state"] == "none",
        };
        if !named {
            out.fail(format!(
                "the ownership View's checkpoint of {resource} is {checkpoint}, not its last seal {:?}",
                sealed.map(|s| s.checkpoint)
            ));
        }
        let confirmed = kernel.operations().any(|r| {
            r.owner == Some(owner.id)
                && r.settled()
                && r.result
                    .as_ref()
                    .is_some_and(|x| x.state == crate::state::TerminalKind::Succeeded)
        });
        if confirmed && row["confirmed"].is_null() {
            out.fail(format!("work {} owns succeeded, and the ownership View names no confirmed state for {resource}", owner.id));
        }
    }
}

/// `unknown_retains_ownership`: an owned Operation that ended unknown keeps its owner holding
/// the resource, and the ownership View's row of each live owner's resource lists it with its
/// age and a resolve on the owner as its next action. One no owner holds keeps a Lease it
/// took until a person's release on it (F192). A store written before F192's fix may hold
/// unknowns that released: the rest check reports them; start a fresh store.
pub(super) fn unknown_retains_ownership(read: &Read<'_>, out: &mut Out<'_>) {
    let kernel = read.kernel;
    for record in kernel.operations() {
        if crate::owner::keeps_its_own(record) {
            unowned_unknown_keeps(read, record, out);
            continue;
        }
        let Some(owner) = record.owner else {
            continue;
        };
        if !record.outcome_unknown() || !record.settled() {
            continue;
        }
        // Only a release resolution lets the owner go; observe again and retry reopen the
        // Operation, which stands unknown again if they do not settle it.
        let resolved = read.holds(owner)
            && read.journal(owner).iter().any(|e| {
                matches!(
                    e.body,
                    Body::Admitted(Admitted::Resolve {
                        resolution: crate::owner::Resolution::ReleaseWithAbsence,
                        ..
                    })
                )
            });
        if resolved {
            continue;
        }
        let Some(owner_record) = kernel.operation(owner) else {
            out.fail(format!(
                "{} ended unknown and its owner {owner} is gone",
                record.id
            ));
            continue;
        };
        let resource = owner_record
            .arguments
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let holds = !owner_record.settled()
            && kernel
                .leases()
                .holder(ResourceKind::Resource, resource)
                .is_some_and(|l| l.holder == owner && l.mode == Mode::Owner);
        if !holds {
            out.fail(format!(
                "{} ({}) ended unknown, and its owner {owner} no longer holds {resource} though no person resolved it",
                record.id, record.capability
            ));
        }
    }
    let Some(Ok(rows)) = ownership_rows(read) else {
        // accepted_work_has_one_owner reports an ownership View that cannot be read.
        return;
    };
    for (owner, resource) in holding_owners(kernel) {
        let Some(row) = rows
            .iter()
            .find(|r| r["resource"].as_str() == Some(resource) && !r["owner"].is_null())
        else {
            continue;
        };
        for unknown in kernel
            .operations()
            .filter(|r| r.owner == Some(owner.id) && r.settled() && r.outcome_unknown())
        {
            let listed = row["unknowns"].as_array().is_some_and(|us| {
                us.iter().any(|u| {
                    u["operation"].as_str() == Some(unknown.id.to_string().as_str())
                        && u["age_seconds"].as_i64().is_some_and(|a| a >= 0)
                        && u.pointer("/next_action/capability").and_then(Value::as_str)
                            == Some(crate::owner::RESOLVE)
                        && u.pointer("/next_action/operation").and_then(Value::as_str)
                            == Some(owner.id.to_string().as_str())
                })
            });
            if !listed {
                out.fail(format!(
                    "{} ({}) stands unknown, and the ownership View's row of {resource} does not name it with its age and a resolve on {}",
                    unknown.id, unknown.capability, owner.id
                ));
            }
        }
    }
}

/// `unknown_retains_ownership` for an Operation no owner holds that ended unknown: unless a
/// person's release is recorded on it, it still holds a Lease it took. That the ownership View
/// lists each such Lease is the example tests' (tests/kernel/unknown_lease.rs): no store can
/// make the View leave out what the Lease table holds.
fn unowned_unknown_keeps(read: &Read<'_>, record: &Operation, out: &mut Out<'_>) {
    let journal = read.journal(record.id);
    let released = journal.iter().any(|e| {
        matches!(
            e.body,
            Body::Admitted(Admitted::Resolve {
                resolution: crate::owner::Resolution::ReleaseWithAbsence,
                ..
            })
        )
    });
    let holds = read
        .kernel
        .leases()
        .all()
        .any(|l| l.holder == record.id && l.mode != Mode::Busy && l.under.is_none());
    if !released && !holds && took_leases(journal) {
        out.fail(format!(
            "{} ({}) ended unknown, and no longer holds the Lease it took though no person released it",
            record.id, record.capability
        ));
    }
}
