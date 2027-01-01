//! Frozen capability registry and registration builder (rust-workspace.md, "The
//! mechanisms as modules"). Pure declaration types live in `forge-kernel-types`.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};
use sw_digest::{Digest, Registry as RegistryKind};

pub(crate) use sw_kernel_types::{
    AsWritten, CLEANUP_KEY, Cancelled, CapabilityDecl, ChildSpec, Cleanup, CleanupPlan, Composite,
    Dispatched, LeaseDecl, LeaseOn, MachineNames, Pin, RegistryError, SchemaDoc,
};

use crate::lease::{Mode, ResourceKind};
use crate::principal::CapabilityName;
use crate::state::{EffectClass, Retention};

/// The capabilities in the kernel's namespace that a composition registers with a handler,
/// because their effect reaches outside the log: enrolment, revocation and quarantine of a
/// peer daemon (rust-r2.md, commit 17), which read the host's `tailscaled` and the peer's
/// claim. The kernel names them and decides them like any Intent; `forge-federation` runs
/// them. The proxy record (commit 19) is one too: it carries a person's Intent to the daemon
/// that owns what it acts on over the tailnet. Every other `kernel.` name stays the kernel's
/// own.
pub const COMPOSED: [&str; 5] = [
    crate::proxy::ENROLL,
    crate::proxy::REVOKE,
    crate::proxy::QUARANTINE,
    crate::proxy::PROXY,
    crate::bundle::UPGRADE,
];

/// Checks a capability's ownership declarations: a capability never takes an owner Lease on
/// a resource directly (the kernel owns them); an owned Lease is an exclusive write on a
/// resource, at most one per capability; only a capability with an owned Lease releases,
/// adopts or seals a checkpoint; and a checkpoint is a reconcilable write that leaves its
/// resource in place.
fn ownership_problem(decl: &CapabilityDecl) -> Option<&'static str> {
    if decl
        .leases
        .iter()
        .any(|l| l.mode == Mode::Owner && l.kind == ResourceKind::Resource)
    {
        return Some(
            "an owner Lease on a resource is the kernel's; declare an owned exclusive Lease instead",
        );
    }
    let owned: Vec<&LeaseDecl> = decl.leases.iter().filter(|l| l.owned).collect();
    if owned
        .iter()
        .any(|l| l.mode != Mode::ExclusiveWrite || l.kind != ResourceKind::Resource)
    {
        return Some("an owned Lease is an exclusive write on a resource");
    }
    if owned.len() > 1 {
        return Some("a capability takes at most one owned Lease");
    }
    if owned.is_empty() && (decl.releases || decl.adopts) {
        return Some("only a capability with an owned Lease releases or adopts its resource");
    }
    if decl.checkpoint {
        if owned.is_empty() {
            return Some(
                "only a capability with an owned Lease seals a checkpoint: the pause is its sub-Lease under the owner",
            );
        }
        if decl.class() != EffectClass::ReconcilableWrite {
            return Some(
                "a checkpoint is a reconcilable write: an interrupted capture is looked up by its attempt",
            );
        }
        if decl.releases || decl.adopts {
            return Some("a checkpoint captures its resource and neither releases nor adopts it");
        }
    }
    None
}

/// Registrations before they are frozen.
#[derive(Debug)]
pub struct RegistryBuilder {
    generation: u64,
    machine_instances: BTreeMap<String, String>,
    decls: BTreeMap<CapabilityName, Arc<CapabilityDecl>>,
}

impl RegistryBuilder {
    /// A builder for the registry Generation `generation`.
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            decls: BTreeMap::new(),
            machine_instances: BTreeMap::new(),
        }
    }

    /// A machine instance and its provider kind. This is runtime routing data,
    /// separate from the digest of the registered capability schemas.
    pub fn machine_instance(&mut self, id: &str, kind: &str) {
        self.machine_instances
            .insert(id.to_owned(), kind.to_owned());
    }

    pub fn register(&mut self, decl: CapabilityDecl) -> Result<&mut Self, RegistryError> {
        if decl.name.as_str().starts_with("kernel.") && !COMPOSED.contains(&decl.name.as_str()) {
            return Err(RegistryError::Reserved(decl.name));
        }
        if self.decls.contains_key(&decl.name) {
            return Err(RegistryError::Duplicate(decl.name));
        }
        if let Some(pointer) = decl.instance.as_ref().filter(|p| !p.starts_with('/')) {
            return Err(RegistryError::InstancePointer {
                pointer: pointer.clone(),
                capability: decl.name,
            });
        }
        if let Some(problem) = ownership_problem(&decl) {
            return Err(RegistryError::Ownership {
                capability: decl.name,
                problem,
            });
        }
        if let Some(problem) = crate::revision::history_problem(&decl) {
            return Err(RegistryError::Recovery {
                capability: decl.name,
                problem: problem.to_string(),
            });
        }
        let checked = match &decl.schedule {
            Some(schedule) => schedule.check(decl.class(), decl.retention),
            None if decl.retention == Retention::LatestOnly => {
                Err(crate::schedule::ScheduleError::RetentionWithoutSchedule)
            }
            None if !decl.triggered_by.is_empty() => {
                Err(crate::schedule::ScheduleError::TriggerWithoutSchedule)
            }
            None => Ok(()),
        };
        if let Err(reason) = checked {
            return Err(RegistryError::Schedule {
                capability: decl.name,
                reason,
            });
        }
        self.decls.insert(decl.name.clone(), Arc::new(decl));
        Ok(self)
    }

    /// The kernel's module lifecycle, `kernel.module.start.v1`, `drain`, `stop` and
    /// `uninstall`, over a composition's module host ([`crate::bundle`]). Their
    /// declarations are the kernel's; a composition that runs no bundle registers none.
    pub fn modules(
        &mut self,
        handlers: &crate::bundle::ModuleHandlers,
    ) -> Result<&mut Self, RegistryError> {
        for decl in crate::bundle::capabilities(handlers)? {
            if self.decls.contains_key(&decl.name) {
                return Err(RegistryError::Duplicate(decl.name));
            }
            self.decls.insert(decl.name.clone(), Arc::new(decl));
        }
        Ok(self)
    }

    /// The kernel's own `kernel.approval.save.v1` over `store`, the daemon's saved
    /// approvals: the one kernel capability a composition supplies a handler for, so an
    /// always reply outlives the process. Its declaration is the kernel's.
    pub fn approvals(
        &mut self,
        store: Arc<dyn crate::approval::ApprovalStore>,
    ) -> Result<&mut Self, RegistryError> {
        let decl = crate::approval::capability(store)?;
        if self.decls.contains_key(&decl.name) {
            return Err(RegistryError::Duplicate(decl.name));
        }
        self.decls.insert(decl.name.clone(), Arc::new(decl));
        Ok(self)
    }

    /// The frozen registry, once every compensation names a registered capability. The
    /// kernel's own `kernel.delegation.grant.v1` is in every registry: the kernel holds a
    /// grant itself.
    pub fn build(mut self) -> Result<Registry, RegistryError> {
        let grant = crate::delegation::capability()?;
        self.decls
            .entry(grant.name.clone())
            .or_insert_with(|| Arc::new(grant));
        for decl in self.decls.values() {
            if let Some(to) = decl.compensates()
                && !self.decls.contains_key(to)
            {
                return Err(RegistryError::NoCompensation {
                    from: decl.name.clone(),
                    to: to.clone(),
                });
            }
        }
        let rows: Vec<Value> = self
            .decls
            .values()
            .map(|d| {
                json!({
                    "name": d.name.as_str(),
                    "effect": d.class().as_str(),
                    "schema_in": d.input.digest().to_string(),
                    "schema_out": d.output.digest().to_string(),
                    "compensates": d.compensates().map(CapabilityName::as_str),
                })
            })
            .collect();
        let digest = sw_digest::digest::<RegistryKind>(&Value::Array(rows).to_string())
            .map_err(|e| RegistryError::Schema(e.to_string()))?;
        Ok(Registry {
            generation: self.generation,
            digest,
            decls: self.decls,
            machine_instances: Arc::new(self.machine_instances),
        })
    }
}

/// The frozen registry.
#[derive(Debug, Clone)]
pub struct Registry {
    generation: u64,
    pub(crate) machine_instances: Arc<BTreeMap<String, String>>,
    digest: Digest<RegistryKind>,
    decls: BTreeMap<CapabilityName, Arc<CapabilityDecl>>,
}

impl Registry {
    /// An exact instance ID takes precedence over any provider kind alias.
    pub fn has_machine_instance(&self, id: &str) -> bool {
        self.machine_instances.contains_key(id)
    }

    pub fn get(&self, name: &CapabilityName) -> Option<&Arc<CapabilityDecl>> {
        self.decls.get(name)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Every declaration, by name.
    pub fn decls(&self) -> impl Iterator<Item = &Arc<CapabilityDecl>> {
        self.decls.values()
    }

    pub fn digest(&self) -> Digest<RegistryKind> {
        self.digest
    }
}
