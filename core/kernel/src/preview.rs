//! A Decision previewed for one call and never recorded: what the policy would decide for a
//! principal calling a capability with these arguments, over the resources admission would
//! ask about and the modules' facts, as [`crate::pipeline`]'s Decide stage asks it. It
//! grants nothing and writes nothing. A transport reads it before serving a read outside any
//! Operation (fast-agent-workspace-plan.md, section 4.4), and submits the Intent as usual
//! whenever it is not `allow`, so an ask or a denial is still decided and recorded.
//!
//! Before the policy is read, the call passes every check admission would make of a new
//! Intent of it, so a fast read is never served where its Intent would be refused: the
//! daemon is not giving way, no module withholds the capability, the arguments pass its
//! schema and its own check of them ([`checked`]), a delegated run's grant
//! takes a new Intent, its admission bucket included, and the principal's admission budget
//! has a token. Each is refused as admission refuses it. A preview charges no bucket: a
//! delegated run's fast read is charged when it is recorded on its grant, as a `Read` whose
//! `acting` is `Sending`.

use std::borrow::Cow;

use jiff::Timestamp;
use serde_json::Value;

use crate::bucket::{BucketKey, Exhausted};
use crate::delegation::Acting;
use crate::error::{Code, Refusal};
use crate::kernel::Kernel;
use crate::policy::{Effect, ModuleFacts, Question};
use crate::principal::{CapabilityName, Delegation, Principal};
use crate::reason;
use crate::state::EffectClass;

/// `arguments` checked against `decl`'s schema and then its own check of them, as admission
/// and a preview check them before any policy is read.
pub(crate) fn checked(
    decl: &crate::registry::CapabilityDecl,
    arguments: &Value,
) -> Result<(), Refusal> {
    decl.input
        .check(arguments)
        .map_err(|why| Refusal::new(Code::Failed, reason::SW_ARGUMENTS_INVALID, why))?;
    if let Some(admits) = &decl.admits {
        (admits.0)(arguments)
            .map_err(|refused| Refusal::new(Code::Failed, refused.reason, refused.message))?;
    }
    Ok(())
}

/// Only the selector changes. The idempotence key continues to cover the
/// caller's submitted payload even when the owner changes before a retry.
pub(crate) fn binding(
    core: &crate::kernel::Core,
    decl: &crate::registry::CapabilityDecl,
    arguments: &Value,
) -> Result<Option<String>, Refusal> {
    let Some(bind) = &decl.bind_machine else {
        return Ok(None);
    };
    let Some(machine) = arguments.get("machine").and_then(Value::as_str) else {
        return Ok(None);
    };
    let bound = (bind.0)(arguments, &crate::pipeline::machine_names(core))
        .map_err(|refused| Refusal::new(Code::Failed, refused.reason, refused.message))?;
    Ok(bound.filter(|name| name != machine))
}

pub(crate) fn apply_binding(arguments: &mut Value, name: String) {
    if let Some(machine) = arguments.get_mut("machine") {
        *machine = Value::String(name);
    }
}

impl Kernel {
    /// The outcome the policy would give `principal`, under `delegation`, calling
    /// `capability` with `arguments` at `now`, and the capability's effect class. A
    /// capability this registry does not hold is refused `unknown-capability`, and a call
    /// admission would refuse is refused as admission refuses it.
    pub fn preview(
        &self,
        principal: &Principal,
        delegation: Option<&Delegation>,
        capability: &CapabilityName,
        arguments: &Value,
        now: Timestamp,
    ) -> Result<(Effect, EffectClass), Refusal> {
        self.preview_in(
            principal,
            delegation,
            capability,
            arguments,
            Default::default(),
            now,
        )
    }

    /// As [`Self::preview`], evaluating the resource and policy in the caller's Context.
    pub fn preview_in(
        &self,
        principal: &Principal,
        delegation: Option<&Delegation>,
        capability: &CapabilityName,
        arguments: &Value,
        context: crate::context::ContextId,
        now: Timestamp,
    ) -> Result<(Effect, EffectClass), Refusal> {
        self.preview_bound_in(
            principal,
            delegation,
            capability,
            &mut Cow::Borrowed(arguments),
            context,
            now,
        )
    }

    /// Keep the exact selector policy considered for a read served outside an Operation.
    pub fn preview_bound_in(
        &self,
        principal: &Principal,
        delegation: Option<&Delegation>,
        capability: &CapabilityName,
        arguments: &mut Cow<'_, Value>,
        context: crate::context::ContextId,
        now: Timestamp,
    ) -> Result<(Effect, EffectClass), Refusal> {
        let core = &self.core;
        let decl = core.registry.get(capability).ok_or_else(|| {
            Refusal::new(
                Code::UnknownCapability,
                reason::SW_CAPABILITY_UNKNOWN,
                format!("no capability {capability} is registered"),
            )
        })?;
        if core.is_giving_way() {
            return Err(Refusal::new(
                Code::AuthorityUnavailable,
                reason::SW_DAEMON_GIVING_WAY,
                "the daemon is giving way and admits nothing new",
            )
            .retryable());
        }
        if let Some(refusal) = core.modules.withholding(capability) {
            return Err(refusal);
        }
        checked(decl, arguments)?;
        if let Some(bound) = binding(core, decl, arguments)? {
            apply_binding(arguments.to_mut(), bound);
        }
        if let Some(delegation) = delegation
            && delegation.proxy.is_none()
        {
            crate::delegation::check(core, principal, delegation, Acting::Sending, now)?;
        }
        if core.config.admission.is_some() {
            let key = BucketKey::new(format!("principal:{principal}"));
            if let Some(bucket) = core.buckets.row(&key, now)
                && bucket.tokens < 1.0
            {
                return Err(Exhausted {
                    key,
                    tokens: bucket.tokens,
                    capacity: bucket.capacity,
                    needed: 1,
                }
                .into());
            }
        }
        let question = Question {
            principal: principal.clone(),
            delegation: delegation.cloned(),
            action: capability.to_string(),
            effect_class: Some(decl.class()),
            resources: crate::pipeline::resources(core, decl, arguments, &context),
            destination: None,
            facts: Default::default(),
            intent: None,
            context,
        };
        let modules = collect_policy_facts(core, decl, arguments, &question);
        let outcome = crate::policy::evaluate_effect(&question, &modules, &core.policy, now);
        Ok((outcome, decl.class()))
    }
}

/// Collects module facts from registered [`crate::FactSource`]s plus any argument-derived
/// facts declared on `decl.policy_facts`.
pub(crate) fn collect_policy_facts(
    core: &crate::kernel::Core,
    decl: &crate::registry::CapabilityDecl,
    arguments: &Value,
    question: &Question,
) -> Vec<ModuleFacts> {
    let mut modules: Vec<ModuleFacts> = core
        .facts
        .iter()
        .filter_map(|source| source.facts(question))
        .collect();
    if let Some(extract) = &decl.policy_facts {
        let facts = (extract.0)(arguments);
        if !facts.is_empty() {
            modules.push(ModuleFacts {
                source: format!("capability:{}", decl.name),
                facts,
            });
        }
    }
    modules
}
