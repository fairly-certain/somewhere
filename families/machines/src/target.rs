//! The machine a guest read or run names, resolved once through its instance's inventory:
//! the instance, the qualified name a View row carries, the name its instance lists, the
//! state it is in and its runtime identity, which a later read compares to say whether its
//! evidence is still this machine's.

use sw_compute::{InstanceId, InventoryQuery, OperationContext, Resource};
use sw_kernel_types::{Code, EffectError};

use crate::guest::Reach;
use crate::handlers::{Instances, refused};

pub use crate::reason::{SW_MACHINE_GUEST_UNREACHABLE, SW_MACHINE_NOT_FOUND};

/// One resolved machine.
pub(crate) struct Target {
    pub(crate) instance: InstanceId,
    /// `<kind>/<name>`, as the machines View's rows name it.
    pub(crate) qualified: String,
    /// The name its instance lists.
    pub(crate) name: String,
    pub(crate) resource: Resource,
    /// The machine's guest under the effect's attempt.
    pub(crate) guest: Reach,
}

impl Target {
    /// The machine `machine` on the instance `instance` names, with its guest, under the
    /// attempt `op` of the effect that reads or runs.
    pub(crate) async fn resolve(
        instances: &Instances,
        op: &OperationContext,
        machine: &str,
        instance: Option<&str>,
        context: &sw_kernel_types::ContextId,
        delegated: bool,
    ) -> Result<Self, EffectError> {
        let (id, served, name) = instances.target(machine, instance)?;
        let qualified = format!("{}/{}", served.kind, name.name);
        instances
            .check_machine_context_visibility(&id, &name.name, &qualified, context, delegated)?;
        let executor = served.guest.clone().ok_or_else(|| {
            refused(
                SW_MACHINE_GUEST_UNREACHABLE,
                format!(
                    "the {id} instance reaches no guest: start swd with --somewhere naming the executable guest commands run through"
                ),
            )
        })?;
        let inventory = served.inventory.clone().ok_or_else(|| {
            refused(
                SW_MACHINE_GUEST_UNREACHABLE,
                format!("the {id} instance keeps no inventory to find {machine} in"),
            )
        })?;
        // Query inventory directly without `Idleness::Probed` (`BUSY_PROBE`): callers of
        // `Target::resolve` (`facts.observe.v1`, `build.plan.v1`, `build.run.v1`) never read
        // `resource.idle_since`, so running a synchronous guest vsock busy probe wastes a round-trip.
        let page = inventory
            .observe(InventoryQuery {
                names: vec![name.name.clone()],
                ..InventoryQuery::default()
            })
            .await?;
        let qualified = format!("{}/{}", served.kind, name.name);
        let Some(resource) = page.find(&name.name).cloned() else {
            let why = if page.complete() {
                format!("{id} lists no machine {}", name.name)
            } else {
                format!(
                    "{id}'s inventory could not be read whole, and {} is not in the part read",
                    name.name
                )
            };
            return Err(EffectError {
                code: Code::Failed,
                reason: SW_MACHINE_NOT_FOUND,
                message: format!(
                    "{why}: read the machines View (sw fleet) for the names it has, and name the machine as provider/name"
                ),
                chain: Vec::new(),
                retryable: !page.complete(),
            });
        };
        Ok(Self {
            instance: id,
            qualified,
            name: name.name,
            resource,
            guest: Reach::new(executor, op.clone()),
        })
    }
}
