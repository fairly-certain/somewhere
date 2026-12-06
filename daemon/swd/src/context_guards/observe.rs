//! Context-boundary guard for `providers.observe.v1`.

use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_kernel::{
    CapabilityDecl, Effect, EffectCall, EffectError, EffectFuture, Execute, Interacted,
    InteractionReply, Receipt,
};

use super::ProviderBoundaryPolicy;

struct ProvidersObserveGuard {
    inner: Arc<dyn Execute>,
    policy: ProviderBoundaryPolicy,
}

fn filter_providers_output(
    output: &mut Map<String, Value>,
    allow: &(dyn Fn(&str) -> bool + Send + Sync),
) -> (usize, usize) {
    let mut healthy = 0usize;
    let mut total = 0usize;
    if let Some(Value::Array(rows)) = output.get_mut("providers") {
        rows.retain(|row| {
            row.get("instance")
                .and_then(Value::as_str)
                .is_some_and(allow)
        });
        total = rows.len();
        healthy = rows
            .iter()
            .filter(|row| row.get("health").and_then(Value::as_str) == Some("ok"))
            .count();
    }
    for key in ["alerts", "alert_states", "quota_mismatches"] {
        if let Some(Value::Array(rows)) = output.get_mut(key) {
            rows.retain(|row| {
                row.get("instance")
                    .and_then(Value::as_str)
                    .is_some_and(allow)
            });
        }
    }
    (healthy, total)
}

fn filter_providers_receipt(receipt: &mut Receipt, allow: &(dyn Fn(&str) -> bool + Send + Sync)) {
    let (healthy, total) = filter_providers_output(&mut receipt.output, allow);
    receipt.summary = format!("{healthy} of {total} provider instances are healthy.");
    if let Some(native) = receipt.native.as_object_mut() {
        native.insert("instances".into(), json!(total));
    }
}

impl Execute for ProvidersObserveGuard {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        if call.context.is_default() && call.delegation.is_none() {
            return self.inner.execute(call);
        }
        let policy = self.policy.clone();
        let ctx = call.context.clone();
        let delegated = call.delegation.is_some();
        let filter: sw_extensions::provider::ObserveFilter =
            Arc::new(move |id: &str| policy.allows_instance(&ctx, delegated, id));
        let inner = self.inner.clone();
        Box::pin(async move {
            let mut receipt = sw_extensions::provider::scope_provider_observe(
                filter.clone(),
                inner.execute(call),
            )
            .await?;
            filter_providers_receipt(&mut receipt, filter.as_ref());
            Ok(receipt)
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        if call.context.is_default() && call.delegation.is_none() {
            return self.inner.interact(call, latest);
        }
        let policy = self.policy.clone();
        let ctx = call.context.clone();
        let delegated = call.delegation.is_some();
        let filter: sw_extensions::provider::ObserveFilter =
            Arc::new(move |id: &str| policy.allows_instance(&ctx, delegated, id));
        let inner = self.inner.clone();
        Box::pin(async move {
            let mut interacted = sw_extensions::provider::scope_provider_observe(
                filter.clone(),
                inner.interact(call, latest),
            )
            .await?;
            match &mut interacted {
                Interacted::Done(receipt) => filter_providers_receipt(receipt, filter.as_ref()),
                Interacted::Stepped(stepped) => {
                    filter_providers_receipt(&mut stepped.0, filter.as_ref());
                }
                Interacted::Checked(checked) => {
                    let (healthy, total) =
                        filter_providers_output(&mut checked.output, filter.as_ref());
                    checked.summary =
                        format!("{healthy} of {total} provider instances are healthy.");
                }
                Interacted::Ask(_) | Interacted::Await(_) => {}
            }
            Ok(interacted)
        })
    }
}

pub(super) fn wrap_providers_observe(decl: &mut CapabilityDecl, policy: ProviderBoundaryPolicy) {
    let wrapped = match &decl.effect {
        Effect::RepeatableRead(inner) => Effect::RepeatableRead(Arc::new(ProvidersObserveGuard {
            inner: inner.clone(),
            policy,
        })),
        Effect::IdempotentWrite(inner) => {
            Effect::IdempotentWrite(Arc::new(ProvidersObserveGuard {
                inner: inner.clone(),
                policy,
            }))
        }
        Effect::NonReplayable(inner) => Effect::NonReplayable(Arc::new(ProvidersObserveGuard {
            inner: inner.clone(),
            policy,
        })),
        Effect::ReconcilableWrite(_) => return,
    };
    decl.effect = wrapped;
}
