//! A provider instance's writer (fixtures decision 44): a capability that takes its instance
//! from its arguments ([`CapabilityDecl::instance`]) runs each effect on that instance's
//! worker, and its writes on one instance run one at a time. A write whose instance's writer
//! another write holds stays accepted, with no `effect_begun`, until that write's effect
//! returns; writes on other instances never wait for it, and reads never take the writer.
//!
//! Where an instance's writer stands is [`Writer`], decided once per begin from the effects
//! in flight and those this step already started.

use serde_json::Value;

use crate::cursor::Epoch;
use crate::id::{DaemonId, OperationId};
use crate::kernel::Core;
use crate::pipeline::Running;
use crate::registry::CapabilityDecl;
use crate::state::EffectClass;

/// Where one provider instance's writer stands when a write would begin on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Writer {
    /// The capability reads, or does not take its instance from its arguments: there is no
    /// writer to take.
    Unbound,
    /// No other write on the instance is in flight: the write begins and takes the writer.
    Free,
    /// Another write on the instance is in flight: the write waits, accepted, until that
    /// one's effect returns.
    Held(OperationId),
}

impl Writer {
    /// The writer `decl`'s write with `arguments` would take for Operation `operation`,
    /// given the effects in flight and those `started` this step.
    pub(crate) fn of(
        core: &Core,
        started: &[Running],
        decl: &CapabilityDecl,
        arguments: &Value,
        operation: OperationId,
    ) -> Writer {
        if !takes_writer(decl) {
            return Writer::Unbound;
        }
        let instance = decl.instance_in(arguments);
        let holder = core
            .running
            .values()
            .chain(started)
            .map(|r| &r.request)
            .filter(|r| r.attempt.operation != operation && r.provider == instance)
            .find(|r| {
                core.records
                    .get(&r.attempt.operation)
                    .and_then(|record| core.decl_for(record))
                    .is_some_and(|d| takes_writer(&d))
            });
        match holder {
            Some(request) => Writer::Held(request.attempt.operation),
            None => Writer::Free,
        }
    }

    /// Whether the write may begin now.
    pub(crate) fn begins(self) -> bool {
        match self {
            Writer::Unbound | Writer::Free => true,
            Writer::Held(_) => false,
        }
    }
}

/// Whether `decl`'s effects take their instance's writer: a write whose instance its
/// arguments name.
fn takes_writer(decl: &CapabilityDecl) -> bool {
    decl.instance.is_some() && decl.class() != EffectClass::RepeatableRead
}

/// The worker an `effect_begun` names: `<daemon>/<epoch>/<instance>` for a capability that
/// takes its instance from its arguments, `<daemon>/<epoch>` for any other.
pub(crate) fn worker(
    daemon: DaemonId,
    epoch: Epoch,
    decl: &CapabilityDecl,
    instance: &str,
) -> String {
    match decl.instance {
        Some(_) => format!("{daemon}/{epoch}/{instance}"),
        None => format!("{daemon}/{epoch}"),
    }
}
