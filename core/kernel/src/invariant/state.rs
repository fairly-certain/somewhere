//! The predicates over the Lease table, the wake index and the Views.

use std::collections::BTreeMap;

use super::{Out, Read};
use crate::entry::Body;
use crate::kernel::ViewRequest;
use crate::lease::{Mode, ResourceKind};

/// `exclusive_lease_single_holder`. At a commit, only a Lease the touched Operations hold is
/// judged: a second holder beside one of theirs, or one of theirs held after they settled.
/// The rest check judges every Lease. An Operation whose outcome is unknown stays the holder
/// of what it held (F192): one no owner holds releases none of its Leases at its settlement.
/// A store written before F192's fix may hold unknowns that released at their settlement: a
/// debug daemon stops on them at the commit that touches one; start a fresh store or use a
/// release build, which checks no invariant.
pub(super) fn exclusive_lease_single_holder(read: &Read<'_>, out: &mut Out<'_>) {
    let kernel = read.kernel;
    let judged = |holder| read.whole || read.order.contains(&holder);
    // A resource has one holder, and an owned one also one sub-Lease under its owner.
    let mut holders: BTreeMap<(ResourceKind, String, bool), &crate::lease::Lease> = BTreeMap::new();
    for lease in kernel.leases().all() {
        if lease.mode == Mode::CompatibleRead {
            continue;
        }
        let key = (
            lease.resource.kind,
            lease.resource.id.clone(),
            lease.under.is_some(),
        );
        if let Some(other) = holders.insert(key, lease)
            && (judged(other.holder) || judged(lease.holder))
        {
            out.fail(format!(
                "{} has two holders: {} and {}",
                lease.resource, other.id, lease.id
            ));
        }
        if !judged(lease.holder) {
            continue;
        }
        let Some(record) = kernel.operation(lease.holder) else {
            continue;
        };
        // An unknown outcome keeps the resource, and so does the fault of an authoritative
        // provider that broke its promise to answer, whose outcome is unknown too.
        if record.settled() && !(record.outcome_unknown() && lease.mode != Mode::Busy) {
            out.fail(format!(
                "settled Operation {} still holds Lease {}",
                lease.holder, lease.id
            ));
        }
    }
    let unowned_unknowns = kernel
        .operations()
        .filter(|r| judged(r.id) && crate::owner::keeps_its_own(r));
    for record in unowned_unknowns {
        let released = read.journal(record.id).iter().find_map(|e| {
            if let Body::Settled(settled) = &e.body {
                settled.leases_released.first()
            } else {
                None
            }
        });
        if let Some(lease) = released {
            out.fail(format!(
                "settled Operation {} ended unknown and released Lease {lease} at its settlement",
                record.id
            ));
        }
    }
}

/// `every_wait_subject_indexed`.
pub(super) fn every_wait_subject_indexed(read: &Read<'_>, out: &mut Out<'_>) {
    let kernel = read.kernel;
    let index = kernel.wake_index();
    // At a commit, only the touched Operations' waits; the rest check reads every waiter's.
    let indexed = if read.whole {
        index.indexes_every_subject()
    } else {
        read.order.iter().all(|op| index.indexes_subjects_of(*op))
    };
    if !indexed {
        out.fail("a waiter's subject is missing from the index by subject or by instant");
    }
    for id in &read.order {
        let Some(waiting) = kernel.operation(*id).and_then(|r| r.waiting.as_ref()) else {
            continue;
        };
        for subject in waiting.subjects.iter().filter(|s| !s.satisfied) {
            let indexed = index
                .wait(*id)
                .is_some_and(|w| w.subjects.contains(&subject.subject));
            if !indexed {
                out.fail(format!(
                    "{id} waits on {}, which the wake index does not hold",
                    subject.subject
                ));
            }
        }
    }
}

/// `view_coverage_never_folds`, over the Views the rest check names.
pub(super) fn view_coverage_never_folds(read: &Read<'_>, out: &mut Out<'_>) {
    let Some(rest) = &read.rest else {
        return;
    };
    for view in &rest.views {
        let request = ViewRequest {
            view: view.clone(),
            operation: None,
            budget: crate::fold::Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        };
        let page = match read.kernel.view(request, rest.now) {
            Ok(page) => page,
            Err(refusal) => {
                out.fail(format!("the {view} View cannot be read: {refusal}"));
                continue;
            }
        };
        for coverage in page.coverage {
            if coverage.status == crate::fold::CoverageStatus::Unavailable && coverage.complete {
                out.fail(format!(
                    "{view} View: unavailable source {} is reported complete",
                    coverage.source
                ));
            }
        }
    }
}
