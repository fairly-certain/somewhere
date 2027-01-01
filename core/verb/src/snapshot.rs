//! A family's golden files in a stable printed form:
//!
//! - [`schema`], a row of `families/<family>/tests/schemas.json`: the capability's name, class,
//!   both digests and both canonical documents;
//! - [`declaration`], a row of `tests/declarations.json`: every member of [`CapabilityDecl`],
//!   so a changed timeout, Lease, flag or schedule is a reviewed diff, as a changed schema is
//!   in `schemas.json`. A member is printed as its JSON value where it has a plain one and as
//!   its `Debug` text otherwise; a function the declaration holds, such as a composite's plan
//!   or a Lease's derivation, prints only that it is there;
//! - [`derivations`], beside a declaration's row: what each derived resource and Lease
//!   answers for a fixed set of arguments, so a changed derivation is a reviewed diff too;
//! - [`DirectCall`], the call a failures table drives a handler with, its provider worked out
//!   from the declaration as the kernel's driver does, so a receipt's `provider` column is the
//!   code's answer and not the test's;
//! - [`reasons`], `tests/reasons.json`: each reason's class and hint, as the composition root
//!   takes them.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sw_kernel_types::next::Hint;
use sw_kernel_types::reason::Class;
use sw_kernel_types::{
    Attempt, CapabilityDecl, CapabilityName, DaemonId, DaemonIdentity, EffectCall, IntentKey,
    LeaseOn, MachineNames, OperationId, ResourceAt,
};

fn debug<T: std::fmt::Debug>(value: &T) -> Value {
    json!(format!("{value:?}"))
}

/// `decl` as one JSON object with one member for each of its members.
pub fn declaration(decl: &CapabilityDecl) -> Value {
    // Every member by name and no `..`: a member the kernel adds fails to compile here until
    // the snapshot prints it.
    let CapabilityDecl {
        name,
        input,
        output,
        effect,
        provider,
        instance,
        bulkhead,
        bulk,
        leases,
        restart_limit,
        when_busy,
        steerable,
        interruptible,
        compensation,
        retention,
        resource,
        publishes,
        composite,
        recovery_budget,
        timeout,
        schedule,
        triggered_by,
        trigger_scope,
        follow_up,
        evidence,
        describe,
        origin,
        fixed_resources,
        run,
        reads_snapshots,
        secret,
        releases,
        adopts,
        checkpoint,
        pins,
        recovery,
        admits,
        bind_machine,
        redact,
        redact_journal,
        redact_result_journal,
        policy_facts,
        child_of,
    } = decl;
    let mut row = json!({
        "name": name.as_str(),
        "input": input.digest().to_string(),
        "output": output.digest().to_string(),
        "effect": effect.class(),
        "provider": provider,
        "instance": instance,
        "bulkhead": debug(bulkhead),
        "bulk": bulk,
        "leases": leases.iter().map(debug).collect::<Vec<_>>(),
        "restart_limit": restart_limit.get(),
        "when_busy": debug(when_busy),
        "steerable": steerable,
        "interruptible": interruptible,
        "compensation": debug(compensation),
        "retention": debug(retention),
        "resource": debug(resource),
        "publishes": publishes,
        "composite": debug(composite),
        "recovery_budget": debug(recovery_budget),
        "timeout": debug(timeout),
        "schedule": debug(schedule),
        "triggered_by": triggered_by.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
        "follow_up": follow_up.is_some(),
        "evidence": evidence,
        "describe": debug(describe),
        "origin": debug(origin),
        "fixed_resources": fixed_resources,
        "run": run.as_ref().map(ToString::to_string),
        "reads_snapshots": reads_snapshots,
        "secret": secret,
        "releases": releases,
        "adopts": adopts,
        "checkpoint": checkpoint,
        "pins": debug(pins),
        "recovery": debug(recovery),
    });
    // Printed only where a capability declares one, so every snapshot without one stands.
    if *trigger_scope != sw_kernel_types::TriggerScope::AnyContext
        && let Some(members) = row.as_object_mut()
    {
        members.insert("trigger_scope".into(), debug(trigger_scope));
    }
    if bind_machine.is_some()
        && let Some(members) = row.as_object_mut()
    {
        members.insert("bind_machine".into(), json!(true));
    }
    if admits.is_some()
        && let Some(members) = row.as_object_mut()
    {
        members.insert("admits".into(), json!(true));
    }
    if redact.is_some()
        && let Some(members) = row.as_object_mut()
    {
        members.insert("redact".into(), json!(true));
    }
    if redact_journal.is_some()
        && let Some(members) = row.as_object_mut()
    {
        members.insert("redact_journal".into(), json!(true));
    }
    if redact_result_journal.is_some()
        && let Some(members) = row.as_object_mut()
    {
        members.insert("redact_result_journal".into(), json!(true));
    }
    if policy_facts.is_some()
        && let Some(members) = row.as_object_mut()
    {
        members.insert("policy_facts".into(), json!(true));
    }
    if let Some(child_of) = child_of
        && let Some(members) = row.as_object_mut()
    {
        members.insert("child_of".into(), json!(child_of.parent.as_str()));
    }
    row
}

/// `decl`'s row of a schema snapshot: its name, effect class, both digests and both documents
/// as compact text. serde_json's map is ordered by key, so the compact text is the canonical
/// form of a document that holds no number and no escaped character, which every capability's
/// does today; the digest is over the canonical form whatever it holds.
pub fn schema(decl: &CapabilityDecl) -> Result<Value, serde_json::Error> {
    Ok(json!({
        "name": decl.name.as_str(),
        "class": decl.class(),
        "input_digest": decl.input.digest().to_string(),
        "output_digest": decl.output.digest().to_string(),
        "input": serde_json::to_string(decl.input.value())?,
        "output": serde_json::to_string(decl.output.value())?,
    }))
}

/// What each derived member of `decl` answers for each of `cases`, a name and the arguments,
/// with machines named by `machines`: `"resource"` for a derived resource and `"lease <n>"`
/// for each derived Lease, `n` its index in the declaration's Leases, each one an object of
/// the cases' answers, a missing answer `null`. A member read from a pointer, or fixed, is
/// printed by [`declaration`] already and is not here; `None` when `decl` derives nothing.
///
/// The cases are the family's, fixed in its test: a member missing, a member of the wrong
/// type, every member, none, and an odd string (empty, with a slash, with spaces), so a
/// derivation that changes what it answers for any of them fails the golden test.
pub fn derivations(
    decl: &CapabilityDecl,
    cases: &[(&str, Value)],
    machines: &dyn MachineNames,
) -> Option<Value> {
    let answers = |derive: &dyn Fn(&Value) -> Option<String>| {
        Value::Object(
            cases
                .iter()
                .map(|(name, arguments)| ((*name).to_owned(), json!(derive(arguments))))
                .collect::<Map<_, _>>(),
        )
    };
    let mut derived = Map::new();
    if let Some(resource @ (ResourceAt::Derived(_) | ResourceAt::Machine(_))) = &decl.resource {
        // The resource as the kernel reads it, an empty answer none.
        derived.insert(
            "resource".into(),
            answers(&|arguments| resource.find(arguments, machines)),
        );
    }
    for (at, lease) in decl.leases.iter().enumerate() {
        if let LeaseOn::Derived(derive) = &lease.on {
            derived.insert(
                format!("lease {at}"),
                answers(&|arguments| (derive.0)(arguments, machines)),
            );
        }
    }
    (!derived.is_empty()).then_some(Value::Object(derived))
}

/// A family's reasons as the composition root takes them, keyed by reason: each one's
/// `"class"`, `"Permanent"` or `"Transient"`, or `"unregistered"` where `classes` names none,
/// and its `"hint"`, or `null` where `hints` names none. A family whose classes the root
/// does not register passes no classes, so every one of its reasons reads `"unregistered"`:
/// the kernel treats it as transient. A reason named twice in either list is refused, since
/// the root would keep only one of them.
pub fn reasons(classes: &[Class], hints: &[Hint]) -> Result<Value, String> {
    let mut by_reason: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for class in classes {
        let row = by_reason.entry(class.reason.to_string()).or_default();
        let persistence = json!(format!("{:?}", class.persistence));
        if row.insert("class".into(), persistence).is_some() {
            return Err(format!("{} is classed twice", class.reason));
        }
    }
    for hint in hints {
        let row = by_reason.entry(hint.reason.to_owned()).or_default();
        if row.insert("hint".into(), json!(hint.next)).is_some() {
            return Err(format!("{} is hinted twice", hint.reason));
        }
    }
    Ok(Value::Object(
        by_reason
            .into_iter()
            .map(|(reason, mut row)| {
                row.entry("class").or_insert_with(|| json!("unregistered"));
                row.entry("hint").or_insert(Value::Null);
                (reason, Value::Object(row))
            })
            .collect(),
    ))
}

/// Everything a direct call of a registry's handler borrows, as a family's failures table
/// builds it: Operation `operation`'s first run, fenced 1, keyed `direct`, accepted at the
/// Unix epoch, for a daemon whose store ran under no other identity, with no fences, children,
/// Leases or steps. Its provider is the one the kernel's driver passes,
/// `decl.instance_in(&arguments)`: the declaration's instance for the arguments, else its
/// provider.
#[derive(Debug, Clone)]
pub struct DirectCall {
    attempt: Attempt,
    daemon: DaemonIdentity,
    context: sw_kernel_types::ContextId,
    capability: CapabilityName,
    arguments: Value,
    provider: String,
    key: IntentKey,
}

impl DirectCall {
    /// The call of `decl` by `operation` with `arguments`.
    pub fn new(
        decl: &CapabilityDecl,
        operation: OperationId,
        arguments: Value,
    ) -> Result<Self, String> {
        let attempt =
            serde_json::from_value(json!({"operation": operation, "restart": 0, "fence": 1}))
                .map_err(|e| e.to_string())?;
        Ok(Self {
            attempt,
            daemon: DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            context: sw_kernel_types::ContextId::default(),
            capability: decl.name.clone(),
            provider: decl.instance_in(&arguments),
            arguments,
            key: IntentKey::new("direct").map_err(|e| e.to_string())?,
        })
    }

    /// The call as the kernel runs it again after `restart` process losses: a repeatable
    /// read or an idempotent write runs under the same Operation with its restart count, and
    /// so its attempt's, raised by one for each (kernel.rs, the resume of an effect in flight).
    #[must_use]
    pub fn restart(mut self, restart: u32) -> Self {
        self.attempt.restart = sw_kernel_types::RestartCount::new(restart);
        self
    }

    /// The provider the call runs on.
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// The call, as the kernel would make it.
    pub fn call(&self) -> EffectCall<'_> {
        EffectCall {
            attempt: &self.attempt,
            daemon: &self.daemon,
            context: &self.context,
            capability: &self.capability,
            arguments: &self.arguments,
            provider: &self.provider,
            fences: &[],
            children: &[],
            key: &self.key,
            accepted: jiff::Timestamp::UNIX_EPOCH,
            leases: &[],
            steps: &[],
            missing: &[],
            delegation: None,
        }
    }
}
