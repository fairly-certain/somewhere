//! Unfenced ancestor Lease borrowing helpers and leaf write-Lease checks for `host.invoke`.

use jiff::Timestamp;
use serde_json::Value;

use crate::context::ContextId;
use crate::error::Refusal;
use crate::id::{LeaseId, OperationId};
use crate::kernel::Core;
use crate::lease::{
    Lease, LeaseError, LeaseRequest, LeaseTable, Mode, Presented, ResourceKind, ResourceRef,
};
use crate::principal::{CapabilityName, Principal};
use crate::registry::CapabilityDecl;
use crate::state::EffectClass;

/// Walks `parent -> grandparent -> ...` through `core.operation_of_conn`, returning every
/// ancestor Operation ID (bounded to guard against pathological cycles).
pub(crate) fn ancestors(
    core: &Core,
    conn: &rusqlite::Connection,
    mut parent: Option<OperationId>,
) -> Vec<OperationId> {
    let mut chain = Vec::new();
    while let Some(id) = parent {
        if chain.contains(&id) || chain.len() >= 64 {
            break;
        }
        chain.push(id);
        parent = core.operation_of_conn(conn, id).and_then(|op| op.parent);
    }
    chain
}

/// Checks whether `current` (a standing Lease on a resource a child wants) can be borrowed
/// from an ancestor in `ancestor_chain` belonging to the same `borrower_principal`.
///
/// - `Some(Ok(lease_id))`: `current` is held by an unfenced ancestor of the same principal
///   (and any owner Lease it sits under is standing and unfenced) -> borrow `lease_id`.
/// - `Some(Err(LeaseError::Stale { .. }))`: `current` is held by an ancestor of the same
///   principal that is already fenced (or whose owner Lease is fenced/gone) -> fence immediately
///   rather than waiting.
/// - `None`: `current` is not held by a same-principal ancestor -> normal contention (`Wait` /
///   `Held`).
pub(crate) fn try_borrow_ancestor(
    core: &Core,
    ancestor_chain: &[OperationId],
    borrower_principal: &Principal,
    current: &Lease,
) -> Option<Result<LeaseId, LeaseError>> {
    if !ancestor_chain.contains(&current.holder) {
        return None;
    }
    if !core
        .records
        .get(&current.holder)
        .is_some_and(|holder_op| &holder_op.principal == borrower_principal)
    {
        return None;
    }
    let owner_ok = match current.under {
        None => true,
        Some(under) => core
            .leases
            .find(under.lease)
            .is_some_and(|o| !o.fenced && o.fence == under.fence),
    };
    if current.fenced || !owner_ok {
        return Some(Err(LeaseError::Stale {
            resource: current.resource.clone(),
            fence: current.fence,
        }));
    }
    Some(Ok(current.id))
}

/// Enforces the leaf write-Lease rule for subprocess `host.invoke`:
///
/// When `parent` holds (or borrows) an exclusive write Lease on any non-`Workflow` resource,
/// an effectful (`!= RepeatableRead`) child capability is refused unless every exclusive
/// write Lease declared by the child borrows one of `parent`'s non-`Workflow` exclusive write
/// Leases (preventing arbitrary multi-resource distributed write orchestration inside a
/// subprocess).
pub(crate) fn check_host_invoke_lease(
    core: &Core,
    parent: OperationId,
    capability: &CapabilityName,
    arguments: &Value,
    context: &ContextId,
    principal: &Principal,
) -> Result<(), String> {
    let Some(decl) = core.decl_of_in(context, capability, principal) else {
        return Ok(());
    };
    if decl.class() == EffectClass::RepeatableRead {
        return Ok(());
    }
    let borrowed = core
        .records
        .get(&parent)
        .map_or(&[][..], |r| r.borrowed_leases.as_slice());
    let mut parent_writes: Vec<(ResourceKind, String)> = Vec::new();
    for lease in core.leases.all() {
        let held_by_parent = lease.holder == parent || borrowed.contains(&lease.id);
        if held_by_parent
            && !lease.fenced
            && lease.mode == Mode::ExclusiveWrite
            && !matches!(
                lease.resource.kind,
                ResourceKind::Workflow | ResourceKind::Busy
            )
        {
            let key = (lease.resource.kind, lease.resource.id.clone());
            if !parent_writes.contains(&key) {
                parent_writes.push(key);
            }
        }
    }
    if parent_writes.is_empty() {
        return Ok(());
    }
    let machines = crate::pipeline::machine_names(core);
    let child_writes: Vec<(ResourceKind, String)> = decl
        .leases
        .iter()
        .filter(|l| l.mode != Mode::CompatibleRead)
        .filter_map(|l| {
            l.resource_in_context(arguments, &machines, context)
                .map(|id| (l.kind, core.leases.held_key_owned(l.kind, id)))
        })
        .collect();
    if child_writes.is_empty() {
        return Err(format!(
            "leaf write-Lease rule: parent {parent} holds an exclusive write Lease on a non-workflow resource and cannot invoke effectful capability {capability} without borrowing that ancestor Lease"
        ));
    }
    let all_borrowed = child_writes
        .iter()
        .all(|target| parent_writes.contains(target));
    if !all_borrowed {
        return Err(format!(
            "leaf write-Lease rule: parent {parent} holds an exclusive write Lease on a non-workflow resource and cannot invoke effectful capability {capability} on an unrelated write resource"
        ));
    }
    Ok(())
}

/// Whether any presented Lease was fenced while an effect ran. Explicitly verifies both the
/// Lease's own fence and any owner Lease fence before tolerating a monotonic forward
/// generation advance (e.g. a borrowing descendant committing a step under an unfenced
/// ancestor Lease).
pub(crate) fn is_fenced_for_completion(leases: &LeaseTable, fences: &[Presented]) -> bool {
    fences.iter().any(|p| {
        let Some(lease) = leases.find(p.lease) else {
            return true;
        };
        if lease.fenced || lease.fence != p.fence {
            return true;
        }
        if let Some(under) = lease.under {
            let owner_ok = leases
                .find(under.lease)
                .is_some_and(|o| !o.fenced && o.fence == under.fence);
            if !owner_ok {
                return true;
            }
        }
        match leases.check(std::slice::from_ref(p)) {
            Ok(()) => false,
            Err(LeaseError::Generation { bound, .. }) if bound >= p.resource.generation => false,
            Err(_) => true,
        }
    })
}

/// Combines an Operation's owned and borrowed Lease IDs without duplicates for binding views.
pub(crate) fn all_lease_ids(owned: &[LeaseId], borrowed: &[LeaseId]) -> Vec<LeaseId> {
    let mut ids = owned.to_vec();
    for id in borrowed {
        if !ids.contains(id) {
            ids.push(*id);
        }
    }
    ids
}

/// What a waiting exclusive-Lease admission waits on: either a standing Lease's release, or a
/// concurrent sibling borrower's settlement.
#[derive(Debug, Clone, Copy)]
pub(crate) enum WaitTarget {
    Lease(LeaseId),
    Borrower(OperationId),
}

/// What an Operation's declared Leases find in the table now: every resource free (or
/// borrowed from an unfenced ancestor), with the requests that take the rest, or one held
/// whose declaration waits.
#[derive(Debug)]
pub(crate) enum LeasePlan {
    Free {
        requests: Vec<Planned>,
        borrowed: Vec<LeaseId>,
    },
    Wait(WaitTarget),
}

/// One Lease to take, and the owner it is taken under (ownership design, decision 1).
#[derive(Debug)]
pub(crate) struct Planned {
    pub(crate) request: LeaseRequest,
    pub(crate) owner: OwnerPlan,
}

/// Whether a Lease is taken under an owner: none, the resource's owner, or one the kernel
/// creates in the same transaction because the resource has none.
#[derive(Debug, Clone, Copy)]
pub(crate) enum OwnerPlan {
    None,
    Under(OperationId),
    Create,
}

/// Outcome of inspecting an exclusive Lease slot against owners, ancestors, and contention.
pub(crate) enum ExclusiveOutcome {
    Take {
        owner: OwnerPlan,
        under: Option<LeaseId>,
    },
    Borrowed(LeaseId),
    Wait(LeaseId),
    WaitBorrower(OperationId),
}

/// Resolves a declared Lease's target [`ResourceRef`] and current generation for `arguments`.
pub(crate) fn resource_for_lease(
    core: &Core,
    lease: &crate::registry::LeaseDecl,
    arguments: &Value,
    machines: &crate::workspace::ViewMachines<'_>,
    context: &ContextId,
    pinned_resource: Option<u64>,
) -> Option<ResourceRef> {
    let id = lease.resource_in_context(arguments, machines, context)?;
    let id = core.leases.held_key_owned(lease.kind, id);
    let generation = match lease.kind {
        ResourceKind::Workspace => core.workspaces.generation(&id),
        ResourceKind::Device
        | ResourceKind::Workflow
        | ResourceKind::Resource
        | ResourceKind::Busy => pinned_resource.unwrap_or(0),
    };
    Some(ResourceRef {
        kind: lease.kind,
        id,
        generation,
    })
}

/// The Operation requesting an exclusive Lease, along with its principal and ancestor chain
/// for unfenced ancestor Lease borrowing checks.
pub(crate) struct Borrower<'a> {
    pub(crate) holder: OperationId,
    pub(crate) principal: &'a Principal,
    pub(crate) ancestors: &'a [OperationId],
}

impl<'a> Borrower<'a> {
    pub(crate) fn new(
        holder: OperationId,
        principal: &'a Principal,
        ancestors: &'a [OperationId],
    ) -> Self {
        Self {
            holder,
            principal,
            ancestors,
        }
    }
}

/// Evaluates an exclusive Lease declaration against the current owner, unfenced ancestors,
/// sibling borrowers, and standing holders.
pub(crate) fn plan_exclusive_lease(
    core: &Core,
    decl: &CapabilityDecl,
    lease: &crate::registry::LeaseDecl,
    resource: &ResourceRef,
    borrower: &Borrower<'_>,
    now: Timestamp,
) -> Result<ExclusiveOutcome, Refusal> {
    let mut owner = crate::pipeline::OwnerPlan::None;
    let mut under = None;
    let at = crate::owner::OwnerAt::of(core, resource.kind, &resource.id);
    let standing = match at {
        crate::owner::OwnerAt::Holding {
            owner: o,
            lease: owner_lease,
        } => {
            owner = crate::pipeline::OwnerPlan::Under(o);
            under = Some(owner_lease);
            core.leases
                .sub_standing(resource.kind, &resource.id, now)
                .holder()
        }
        crate::owner::OwnerAt::Releasing { .. } | crate::owner::OwnerAt::Unowned => core
            .leases
            .standing(resource.kind, &resource.id, now)
            .holder(),
    };
    if let Some(current) = standing
        && let Some(attempt) =
            try_borrow_ancestor(core, borrower.ancestors, borrower.principal, current)
    {
        let lease_id = attempt.map_err(Refusal::from)?;
        // Never allow another sibling to borrow a Lease whose previous borrower ended with an
        // unresolved `OutcomeUnknown` (F192). Always refuse immediately with `Held` (even when
        // `lease.waits` is true) so a waiting child cannot hold its parent open via
        // `SPAWNED_CHILDREN_WAIT_PURPOSE` while waiting on the parent's own Lease (deadlock).
        if let Some(unknown_id) = super::borrow_settle::unresolved_unknown_borrower(core, lease_id)
        {
            let mut refusal: Refusal = LeaseError::Held {
                resource: resource.clone(),
                holder: unknown_id,
                lease: lease_id,
            }
            .into();
            refusal.retryable = false;
            return Err(refusal);
        }
        // Allow immediate nested chain borrowing (`parent -> child -> grandchild`), where every
        // open borrower is in `borrower.ancestors`. If any concurrent sibling/cousin borrower is
        // still open outside `borrower.ancestors` (in `core.records` OR uncommitted in
        // `core.pending`), serialize (wait if `lease.waits`, else refuse).
        if let Some(sib) = super::borrow_settle::active_sibling_borrower(
            core,
            lease_id,
            borrower.holder,
            borrower.ancestors,
        ) {
            if lease.waits {
                return Ok(ExclusiveOutcome::WaitBorrower(sib));
            }
            return Err(LeaseError::Held {
                resource: resource.clone(),
                holder: sib,
                lease: lease_id,
            }
            .into());
        }
        return Ok(ExclusiveOutcome::Borrowed(lease_id));
    }
    match (standing, lease.waits) {
        (None, _) => {}
        (Some(current), true) => return Ok(ExclusiveOutcome::Wait(current.id)),
        (Some(current), false) => {
            return Err(LeaseError::Held {
                resource: resource.clone(),
                holder: current.holder,
                lease: current.id,
            }
            .into());
        }
    }
    if lease.owned && matches!(at, crate::owner::OwnerAt::Unowned) {
        if !decl.adopts
            && core
                .resources
                .get(&resource.id)
                .is_some_and(crate::resource::ResourceRecord::unaccounted)
        {
            return Err(crate::owner::unaccounted(&resource.id, &decl.name));
        }
        owner = crate::pipeline::OwnerPlan::Create;
    }
    Ok(ExclusiveOutcome::Take { owner, under })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use jiff::SignedDuration;
    use serde_json::{Map, json};

    use super::*;
    use crate::effect::{Effect, EffectCall, EffectFuture, Execute, Receipt};
    use crate::error::EffectError;
    use crate::id::RngIds;
    use crate::intent::Intent;
    use crate::kernel::{Kernel, KernelConfig, Submitted};
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::IntentKey;
    use crate::reason;
    use crate::registry::{LeaseDecl, LeaseOn, RegistryBuilder, SchemaDoc};

    #[derive(Debug)]
    struct Noop;

    impl Execute for Noop {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    fn allow_all() -> Policy {
        let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {principal: '*', action: '*'}, effect: allow}\n";
        Policy {
            layers: vec![
                Layer::shipped("test").expect("shipped"),
                Layer::parse("policy.yaml", user_yaml).expect("user"),
            ],
            ceilings: BTreeMap::new(),
            saved: Saved::new(
                "approvals",
                vec![SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                }],
            )
            .expect("saved"),
            evaluator: sw_digest::digest("{}").expect("digest"),
        }
    }

    #[test]
    fn try_borrow_ancestor_and_plan_exclusive_lease_refuse_cross_principal_borrowing() {
        let now: Timestamp = "2026-11-28T12:00:00Z".parse().unwrap();
        let dir = tempfile::tempdir().expect("tempdir");
        let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
        let lease_nowait = LeaseDecl::on(
            ResourceKind::Workspace,
            Mode::ExclusiveWrite,
            LeaseOn::Member("/workspace".into()),
            SignedDuration::from_mins(5),
        );
        let lease_wait = lease_nowait.clone().waiting();
        let mut decl = CapabilityDecl::new(
            CapabilityName::new("work.parent.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::IdempotentWrite(Arc::new(Noop)),
            "test",
        );
        decl.leases = vec![lease_nowait.clone()];

        let mut builder = RegistryBuilder::new(1);
        builder.register(decl.clone()).unwrap();
        let registry = builder.build().unwrap();

        let (mut kernel, _) = Kernel::open(
            &dir.path().join("store.db"),
            registry,
            allow_all(),
            KernelConfig::default(),
            Box::new(RngIds::seeded(42)),
            now,
        )
        .expect("open");

        let alice: Principal = "alice@linux".parse().unwrap();
        let bob: Principal = "bob@linux".parse().unwrap();
        let daemon = Principal::Daemon(kernel.core.daemon);

        let Submitted::Accepted {
            operation: parent_op,
            ..
        } = kernel
            .submit(
                Intent {
                    principal: alice.clone(),
                    delegation: None,
                    parent: None,
                    key: IntentKey::new("parent-ws").unwrap(),
                    capability: CapabilityName::new("work.parent.v1").unwrap(),
                    arguments: json!({"workspace": "ws-1"}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: Default::default(),
                },
                now,
            )
            .expect("submit parent")
        else {
            panic!("expected parent accepted");
        };

        let lease = kernel
            .core
            .leases
            .standing(ResourceKind::Workspace, "ws-1", now)
            .holder()
            .expect("standing lease")
            .clone();
        assert_eq!(lease.holder, parent_op);

        // Same principal in ancestor chain -> borrow allowed.
        assert_eq!(
            try_borrow_ancestor(&kernel.core, &[parent_op], &alice, &lease),
            Some(Ok(lease.id))
        );

        // Different person or local daemon in ancestor chain -> borrow refused.
        assert_eq!(
            try_borrow_ancestor(&kernel.core, &[parent_op], &bob, &lease),
            None
        );
        assert_eq!(
            try_borrow_ancestor(&kernel.core, &[parent_op], &daemon, &lease),
            None
        );

        // Through plan_exclusive_lease: daemon borrower falls through to Held / Wait, never Borrowed.
        let child_id: OperationId = "op_01M6P17C88ZSDZED5SGBPVX9AZ".parse().unwrap();
        let daemon_borrower = Borrower {
            holder: child_id,
            principal: &daemon,
            ancestors: &[parent_op],
        };
        let Err(refused) = plan_exclusive_lease(
            &kernel.core,
            &decl,
            &lease_nowait,
            &lease.resource,
            &daemon_borrower,
            now,
        ) else {
            panic!("cross-principal non-waiting lease must be Held");
        };
        assert_eq!(refused.reason, reason::SW_LEASE_HELD);

        let waited = plan_exclusive_lease(
            &kernel.core,
            &decl,
            &lease_wait,
            &lease.resource,
            &daemon_borrower,
            now,
        )
        .expect("waiting lease yields Wait rather than Borrowed");
        assert!(matches!(waited, ExclusiveOutcome::Wait(id) if id == lease.id));

        // Same principal through plan_exclusive_lease still borrows.
        let alice_borrower = Borrower {
            holder: child_id,
            principal: &alice,
            ancestors: &[parent_op],
        };
        let borrowed = plan_exclusive_lease(
            &kernel.core,
            &decl,
            &lease_nowait,
            &lease.resource,
            &alice_borrower,
            now,
        )
        .expect("same-principal ancestor borrows");
        assert!(matches!(borrowed, ExclusiveOutcome::Borrowed(id) if id == lease.id));
    }
}
