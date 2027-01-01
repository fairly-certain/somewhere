//! `machine.adopt.v1`: adopts an unaccounted machine into this daemon's account.

use std::sync::Arc;

use serde_json::{Map, json};
use sw_kernel_types::{EffectCall, EffectError, Receipt};
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::verb::{Failure, Out, described, of_receipt};

use super::{Instances, WriteArguments, Written, refused};

/// `machine.adopt.v1`: the person's resolution of unaccounted work (durability design,
/// "Recover the actual execution"). It finds the machine its instance lists now, by the name
/// and Generation the person read, and answers its row unchanged: the machine is not started,
/// stopped or touched, and the receipt's Generation enters the kernel's resource fold as
/// this daemon's own, so the row is no longer unaccounted. The kernel's Pin has already
/// refused a Generation that moved since the person read it, which is the identity check:
/// a machine replaced under the same name since is not adopted.
pub(crate) struct Adopt {
    pub(crate) instances: Arc<Instances>,
}

impl Adopt {
    async fn effect(
        &self,
        write: WriteArguments,
        call: EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let (id, served, name) = self
            .instances
            .target(&write.machine, write.instance.as_deref())?;
        let op = sw_compute::OperationContext::of(&call, None);
        let (rows, _) = self.instances.listing(&op, &id).await?;
        let qualified = crate::row::canonical_ref(id.as_str(), &name.name);
        let Some(mut row) = rows.into_iter().find(|row| row.machine == qualified) else {
            return Err(refused(
                crate::target::SW_MACHINE_NOT_FOUND,
                format!(
                    "{id} lists no machine {}, so there is nothing to adopt",
                    name.name
                ),
            ));
        };
        // The instance records this daemon as the machine's owner, so the daemon that
        // owned it before is refused from now on where the kind fences by owner (F58).
        // Record context ownership ONLY after adoption succeeds so failed adoption never mutates state.
        if let Some(lifecycle) = &served.lifecycle {
            lifecycle.adopt(&op, &name.name).await?;
        }
        if !call.context.is_default() {
            let ctx = call.context.as_str();
            self.instances
                .record_machine_context_for_instance(&id, &name.name, &qualified, ctx)?;
            row.context = Some(ctx.to_owned());
            row.metadata.insert("sw.context".to_owned(), ctx.to_owned());
        }
        let generation = row.resource.generation;
        let state = row.observed.clone();
        let mut output = Map::new();
        output.insert(
            "machine".into(),
            json!({
                "name": row.machine,
                "instance": id,
                "changed": false,
                "state": state,
                "row": row,
            }),
        );
        if !call.context.is_default() {
            output.insert(
                "claims".into(),
                json!([{
                    "subject": qualified,
                    "resource": qualified,
                    "type": "machine-context",
                    "cardinality": "one",
                    "object": {
                        "kind": "value",
                        "value": { "context": call.context.as_str() }
                    },
                    "observed_at": call.accepted,
                }]),
            );
        }
        Ok(Receipt {
            provider: id.to_string(),
            native: json!({"adopted": qualified, "generation": generation}),
            output,
            summary: format!("Adopted {qualified} as it is: {state}."),
            resource_generation: Some(generation),
        })
    }
}

impl Verb for Adopt {
    const NAME: &'static str = "machine.adopt.v1";
    type Input = WriteArguments;
    type Output = Out<Written>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        write: WriteArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Written>>, Failure> {
        of_receipt(self.effect(write, call).await?, Out::new)
    }
}
