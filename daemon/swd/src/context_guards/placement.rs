//! Context-boundary guards for `placement.plan.v1` and `compute.advise.v1`.

use std::sync::Arc;

use serde_json::{Map, Value};
use sw_kernel::{
    CapabilityDecl, ContextId, Effect, EffectCall, EffectError, EffectFuture, Execute, Interacted,
    InteractionReply, Receipt,
};

use super::{ProviderBoundaryPolicy, boundary_error};

fn check_instance_or_qualified(
    policy: &ProviderBoundaryPolicy,
    context: &ContextId,
    delegated: bool,
    raw: &str,
) -> Result<(), EffectError> {
    let entry = raw.trim();
    if entry.is_empty() {
        return Ok(());
    }
    if policy.contains_instance(entry) {
        return policy.check_instance(context, delegated, entry);
    }
    if let Some((_, inst)) = entry.split_once('/') {
        let inst = inst.trim();
        if policy.contains_instance(inst) {
            return policy.check_instance(context, delegated, inst);
        }
    }
    if let Some(by_kind) = policy.kind_instances(entry)
        && !by_kind.is_empty()
    {
        if !by_kind
            .iter()
            .any(|id| policy.allows_instance(context, delegated, id))
        {
            return Err(boundary_error(format!(
                "context {:?} cannot access any compute provider instance of kind {entry:?}",
                context.as_str()
            )));
        }
        return Ok(());
    }
    policy.check_instance(context, delegated, entry)
}

pub(super) fn check_placement_plan_args(
    policy: &ProviderBoundaryPolicy,
    context: &ContextId,
    delegated: bool,
    arguments: &Value,
) -> Result<(), EffectError> {
    if !policy.has_provider_bindings() {
        return Ok(());
    }
    for ptr in ["/providers", "/instances"] {
        if let Some(arr) = arguments.pointer(ptr).and_then(Value::as_array) {
            for item in arr {
                if let Some(raw) = item.as_str() {
                    check_instance_or_qualified(policy, context, delegated, raw)?;
                }
            }
        }
    }
    Ok(())
}

fn scoped_placement_args(
    policy: &ProviderBoundaryPolicy,
    context: &ContextId,
    delegated: bool,
    arguments: &Value,
) -> Value {
    let mut cloned = arguments.clone();
    let Some(obj) = cloned.as_object_mut() else {
        return cloned;
    };
    if let Some(Value::Array(providers)) = obj.get("providers").cloned()
        && !providers.is_empty()
    {
        let mut expanded: Vec<Value> = Vec::new();
        for item in providers {
            let Some(raw) = item.as_str() else {
                expanded.push(item);
                continue;
            };
            let entry = raw.trim();
            if !policy.contains_instance(entry)
                && let Some(by_kind) = policy.kind_instances(entry)
                && !by_kind.is_empty()
            {
                for id in by_kind {
                    if policy.allows_instance(context, delegated, id) {
                        expanded.push(Value::String(id.clone()));
                    }
                }
                continue;
            }
            expanded.push(Value::String(raw.to_owned()));
        }
        obj.insert("providers".into(), Value::Array(expanded));
        return cloned;
    }
    let has_empty_or_missing = match obj.get("providers") {
        None => true,
        Some(Value::Array(arr)) => arr.is_empty(),
        Some(_) => false,
    };
    if has_empty_or_missing {
        let allowed = policy.allowed_known_instances(context, delegated);
        if !allowed.is_empty() {
            obj.insert(
                "providers".into(),
                Value::Array(allowed.into_iter().map(Value::String).collect()),
            );
        }
    }
    cloned
}

fn instance_allowed(
    policy: &ProviderBoundaryPolicy,
    context: &ContextId,
    delegated: bool,
    instance: &str,
) -> bool {
    let trimmed = instance.trim();
    if policy.contains_instance(trimmed) {
        return policy.allows_instance(context, delegated, trimmed);
    }
    if let Some((_, inst)) = trimmed.split_once('/') {
        let inst = inst.trim();
        if policy.contains_instance(inst) {
            return policy.allows_instance(context, delegated, inst);
        }
    }
    policy.allows_instance(context, delegated, trimmed)
}

fn row_instance_allowed(
    row: &Value,
    policy: &ProviderBoundaryPolicy,
    context: &ContextId,
    delegated: bool,
) -> bool {
    row.get("instance")
        .and_then(Value::as_str)
        .is_some_and(|inst| instance_allowed(policy, context, delegated, inst))
}

fn filter_plan_output(
    output: &mut Map<String, Value>,
    policy: &ProviderBoundaryPolicy,
    context: &ContextId,
    delegated: bool,
) -> String {
    if let Some(selected) = output.get("selected")
        && !selected.is_null()
        && !row_instance_allowed(selected, policy, context, delegated)
    {
        output.insert("selected".into(), Value::Null);
        output.insert("apply".into(), Value::Null);
    }
    if let Some(apply) = output.get("apply")
        && !apply.is_null()
        && !row_instance_allowed(apply, policy, context, delegated)
    {
        output.insert("apply".into(), Value::Null);
    }
    if let Some(Value::Array(rows)) = output.get_mut("judged") {
        rows.retain(|row| row_instance_allowed(row, policy, context, delegated));
    }
    let mut accepted = 0usize;
    let mut total = 0usize;
    let mut selected_summary: Option<(String, String)> = None;
    if let Some(Value::Object(plan)) = output.get_mut("plan") {
        if let Some(Value::Array(candidates)) = plan.get_mut("candidates") {
            candidates.retain(|row| row_instance_allowed(row, policy, context, delegated));
            total = candidates.len();
            accepted = candidates
                .iter()
                .filter(|c| c.get("accepted").and_then(Value::as_bool) == Some(true))
                .count();
        }
        if let Some(Value::Array(reads)) = plan.get_mut("read") {
            reads.retain(|row| row_instance_allowed(row, policy, context, delegated));
        }
        if let Some(selected) = plan.get("selected")
            && !selected.is_null()
            && !row_instance_allowed(selected, policy, context, delegated)
        {
            plan.insert("selected".into(), Value::Null);
            plan.insert("apply".into(), Value::Null);
        }
        if let Some(apply) = plan.get("apply")
            && !apply.is_null()
            && !row_instance_allowed(apply, policy, context, delegated)
        {
            plan.insert("apply".into(), Value::Null);
        }
        if let Some(pm) = plan.get("pool_member")
            && !pm.is_null()
        {
            let inst_ok = row_instance_allowed(pm, policy, context, delegated);
            let pool_ok = pm
                .get("pool")
                .and_then(Value::as_str)
                .and_then(|name| policy.pool_instance(name))
                .is_none_or(|inst| policy.allows_instance(context, delegated, inst));
            if !inst_ok || !pool_ok {
                plan.insert("pool_member".into(), Value::Null);
            }
        }
        if let Some(Value::Object(sel)) = plan.get("selected")
            && let (Some(owner), Some(inst)) = (
                sel.get("owner").and_then(Value::as_str),
                sel.get("instance").and_then(Value::as_str),
            )
        {
            selected_summary = Some((owner.to_owned(), inst.to_owned()));
        }
    }
    match selected_summary {
        None => format!("No instance fits: {total} candidates, all rejected."),
        Some((owner, inst)) => {
            format!("{accepted} of {total} candidates fit; first fit {inst} on {owner}.")
        }
    }
}

fn filter_plan_receipt(
    receipt: &mut Receipt,
    policy: &ProviderBoundaryPolicy,
    context: &ContextId,
    delegated: bool,
) {
    receipt.summary = filter_plan_output(&mut receipt.output, policy, context, delegated);
}

struct PlacementPlanGuard {
    inner: Arc<dyn Execute>,
    policy: ProviderBoundaryPolicy,
}

impl Execute for PlacementPlanGuard {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let delegated = call.delegation.is_some();
        if let Err(err) =
            check_placement_plan_args(&self.policy, call.context, delegated, call.arguments)
        {
            return Box::pin(async move { Err(err) });
        }
        if call.context.is_default() && !delegated {
            return self.inner.execute(call);
        }
        let policy = self.policy.clone();
        let ctx = call.context.clone();
        let scoped_args = scoped_placement_args(&policy, &ctx, delegated, call.arguments);
        let inner = self.inner.clone();
        Box::pin(async move {
            let scoped_call = EffectCall {
                arguments: &scoped_args,
                ..call
            };
            let mut receipt = inner.execute(scoped_call).await?;
            filter_plan_receipt(&mut receipt, &policy, &ctx, delegated);
            Ok(receipt)
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let delegated = call.delegation.is_some();
        if let Err(err) =
            check_placement_plan_args(&self.policy, call.context, delegated, call.arguments)
        {
            return Box::pin(async move { Err(err) });
        }
        if call.context.is_default() && !delegated {
            return self.inner.interact(call, latest);
        }
        let policy = self.policy.clone();
        let ctx = call.context.clone();
        let scoped_args = scoped_placement_args(&policy, &ctx, delegated, call.arguments);
        let inner = self.inner.clone();
        Box::pin(async move {
            let scoped_call = EffectCall {
                arguments: &scoped_args,
                ..call
            };
            let mut interacted = inner.interact(scoped_call, latest).await?;
            match &mut interacted {
                Interacted::Done(receipt) => {
                    filter_plan_receipt(receipt, &policy, &ctx, delegated);
                }
                Interacted::Stepped(stepped) => {
                    filter_plan_receipt(&mut stepped.0, &policy, &ctx, delegated);
                }
                Interacted::Checked(checked) => {
                    checked.summary =
                        filter_plan_output(&mut checked.output, &policy, &ctx, delegated);
                }
                Interacted::Ask(_) | Interacted::Await(_) => {}
            }
            Ok(interacted)
        })
    }
}

pub(super) fn wrap_placement_plan(decl: &mut CapabilityDecl, policy: ProviderBoundaryPolicy) {
    let wrapped = match &decl.effect {
        Effect::RepeatableRead(inner) => Effect::RepeatableRead(Arc::new(PlacementPlanGuard {
            inner: inner.clone(),
            policy,
        })),
        Effect::IdempotentWrite(inner) => Effect::IdempotentWrite(Arc::new(PlacementPlanGuard {
            inner: inner.clone(),
            policy,
        })),
        Effect::NonReplayable(inner) => Effect::NonReplayable(Arc::new(PlacementPlanGuard {
            inner: inner.clone(),
            policy,
        })),
        Effect::ReconcilableWrite(_) => return,
    };
    decl.effect = wrapped;
}

fn check_advise_output(
    output: &mut Map<String, Value>,
    policy: &ProviderBoundaryPolicy,
    context: &ContextId,
    delegated: bool,
) -> Result<(), EffectError> {
    if let Some(inst) = output.get("instance").and_then(Value::as_str)
        && !instance_allowed(policy, context, delegated, inst)
    {
        return Err(boundary_error(format!(
            "context {:?} cannot access compute provider instance {inst:?}",
            context.as_str()
        )));
    }
    if let Some(fallback) = output.get("fallback")
        && let Some(inst) = fallback.get("instance").and_then(Value::as_str)
        && !instance_allowed(policy, context, delegated, inst)
    {
        output.remove("fallback");
    }
    Ok(())
}

struct ComputeAdviseGuard {
    inner: Arc<dyn Execute>,
    policy: ProviderBoundaryPolicy,
}

impl Execute for ComputeAdviseGuard {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let delegated = call.delegation.is_some();
        if let Err(err) = self.policy.check_call_arguments(
            call.context,
            delegated,
            call.arguments,
            None,
            true,
            false,
            false,
            None,
            None,
        ) {
            return Box::pin(async move { Err(err) });
        }
        if call.context.is_default() && !delegated {
            return self.inner.execute(call);
        }
        let policy = self.policy.clone();
        let ctx = call.context.clone();
        let inner = self.inner.clone();
        Box::pin(async move {
            let mut receipt = inner.execute(call).await?;
            check_advise_output(&mut receipt.output, &policy, &ctx, delegated)?;
            Ok(receipt)
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let delegated = call.delegation.is_some();
        if let Err(err) = self.policy.check_call_arguments(
            call.context,
            delegated,
            call.arguments,
            None,
            true,
            false,
            false,
            None,
            None,
        ) {
            return Box::pin(async move { Err(err) });
        }
        if call.context.is_default() && !delegated {
            return self.inner.interact(call, latest);
        }
        let policy = self.policy.clone();
        let ctx = call.context.clone();
        let inner = self.inner.clone();
        Box::pin(async move {
            let mut interacted = inner.interact(call, latest).await?;
            match &mut interacted {
                Interacted::Done(receipt) => {
                    check_advise_output(&mut receipt.output, &policy, &ctx, delegated)?;
                }
                Interacted::Stepped(stepped) => {
                    check_advise_output(&mut stepped.0.output, &policy, &ctx, delegated)?;
                }
                Interacted::Checked(checked) => {
                    check_advise_output(&mut checked.output, &policy, &ctx, delegated)?;
                }
                Interacted::Ask(_) | Interacted::Await(_) => {}
            }
            Ok(interacted)
        })
    }
}

pub(super) fn wrap_compute_advise(decl: &mut CapabilityDecl, policy: ProviderBoundaryPolicy) {
    let wrapped = match &decl.effect {
        Effect::RepeatableRead(inner) => Effect::RepeatableRead(Arc::new(ComputeAdviseGuard {
            inner: inner.clone(),
            policy,
        })),
        Effect::IdempotentWrite(inner) => Effect::IdempotentWrite(Arc::new(ComputeAdviseGuard {
            inner: inner.clone(),
            policy,
        })),
        Effect::NonReplayable(inner) => Effect::NonReplayable(Arc::new(ComputeAdviseGuard {
            inner: inner.clone(),
            policy,
        })),
        Effect::ReconcilableWrite(_) => return,
    };
    decl.effect = wrapped;
}
