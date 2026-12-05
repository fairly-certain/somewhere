//! Who lends an approval (the policy's `lend.rs`): the composite Operation whose own plan the
//! kernel is dispatching a child from.
//!
//! Every child still gets its own Decision. The kernel names a lender to that Decision only at
//! the two places it dispatches a child itself, from a composite's plan and from a cancelled
//! composite's cleanup plan, so an Intent a client submits under a parent is never lent to,
//! whatever parent and key it names. The parent must have passed its own Decision: one that
//! still waits on its ask has pinned no policy and lends nothing, though a cancel may still
//! dispatch its cleanup. Whether the lender's approval reaches the child is the policy's to
//! say, from its lends, and a lend never lowers a deny or an ask that offers no always.
//!
//! Only a capability of the composition's own registry lends: not one a bundle supplies, not
//! one an untrusted bundle worded, and not a run's own capability. The facts the lender states
//! are the ones its capability derives from the arguments it runs with now, so a steer that
//! changes them changes what it lends.

use serde_json::Value;

use crate::kernel::{Abort, Core};
use crate::operation::Operation;
use crate::pipeline;
use crate::policy::Lender;

/// The lender `parent` is to a child its plan dispatches, with `arguments` its hydrated
/// arguments; none when its capability is not one that may lend.
pub(crate) fn lender(core: &Core, parent: &Operation, arguments: &Value) -> Option<Lender> {
    // An Operation lends only what it was given: it has passed its own Decision, which pins
    // the policy that decided it, it is not waiting on an ask, and it has not settled.
    let asked = parent.waiting.as_ref().is_some_and(|w| w.ask.is_some());
    if asked || parent.settled() || parent.pinned.policy.is_none() {
        return None;
    }
    if parent.pinned.bundle.is_some() {
        return None;
    }
    let decl = core.registry.get(&parent.capability)?;
    if decl.origin.is_some() || decl.run.is_some() || decl.composite.is_none() {
        return None;
    }
    Some(Lender {
        operation: parent.id,
        action: parent.capability.to_string(),
        facts: decl
            .policy_facts
            .as_ref()
            .map(|facts| (facts.0)(arguments))
            .unwrap_or_default(),
    })
}

/// [`lender`] for a parent whose arguments are still as its journal keeps them.
pub(crate) fn lender_of(
    core: &Core,
    conn: &rusqlite::Connection,
    parent: &Operation,
) -> Result<Option<Lender>, Abort> {
    let arguments = pipeline::hydrate_arguments(conn, &parent.arguments)?;
    Ok(lender(core, parent, &arguments))
}
