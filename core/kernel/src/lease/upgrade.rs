//! Before instance-qualified machine names, leases used "kind/name". Bind a
//! unique old owner to the same storage key until it releases. Do not rewrite
//! its journal, wait subject, presentation or sub-leases.

pub(crate) mod workspaces;

use super::{
    Lease, LeaseError, LeaseId, LeaseTable, Mode, ResourceKind, ResourceRef, StoreError, corrupt,
};
use crate::error::{Code, Refusal};
use crate::id::OperationId;
use std::collections::BTreeMap;
use std::sync::Arc;
use sw_store::Store;

pub(super) type Instances = BTreeMap<String, String>;

// Remember the instance on new root leases. The foreign key removes the
// mapping alongside the lease. A lease without this row predates the change.
const DDL: &str = "CREATE TABLE machine_lease_instances (
    lease TEXT PRIMARY KEY REFERENCES leases(id) ON DELETE CASCADE,
    instance TEXT NOT NULL, provider TEXT NOT NULL
) STRICT;";

// Keep the optional context, service slot and repository suffix in the key.
struct MachineKey<'a> {
    scope: &'a str,
    prefix: &'a str,
    rest: &'a str,
}

impl<'a> MachineKey<'a> {
    fn parse(kind: &str, key: &'a str) -> Option<Self> {
        let unscoped = key
            .strip_prefix("ctx:")
            .and_then(|s| s.split_once('/'))
            .map_or(key, |(_, k)| k);
        let machine = match kind {
            "resource" => unscoped.strip_prefix("slot:").unwrap_or(unscoped),
            // Create, provision and refresh hold the host-wide machine workflow
            // while its individual stages take resource leases.
            "workflow" if unscoped == key && key.matches('/').count() == 1 => unscoped,
            "workspace" => unscoped.strip_prefix("ws:")?,
            _ => return None,
        };
        let (prefix, rest) = machine.split_once('/')?;
        // A slash in a repository or home path cannot qualify a bare machine.
        if prefix.contains('#') {
            return None;
        }
        Some(Self {
            scope: key.strip_suffix(machine)?,
            prefix,
            rest,
        })
    }

    fn of(resource: &'a ResourceRef) -> Option<Self> {
        Self::parse(
            match resource.kind {
                ResourceKind::Resource => "resource",
                ResourceKind::Workspace => "workspace",
                ResourceKind::Workflow => "workflow",
                ResourceKind::Device | ResourceKind::Busy => return None,
            },
            &resource.id,
        )
    }

    fn with(&self, qualifier: &str) -> String {
        format!("{}{qualifier}/{}", self.scope, self.rest)
    }
}

/// A first acquisition under a new key must advance past any old kind
/// fence. Look up both by primary key only on a fence-cache miss.
pub(super) fn previous(instances: &Instances, kind: &str, id: &str) -> Option<String> {
    if instances.is_empty() {
        return None;
    }
    let key = MachineKey::parse(kind, id)?;
    let provider = instances.get(key.prefix)?;
    (provider != key.prefix).then(|| key.with(provider))
}

/// Reverse of [`previous`]: when a legacy kind key maps to a single exact
/// instance, return that modern key so fence lookups are symmetric in both
/// directions (e.g. after rollback with mixed live/released leases).
pub(super) fn exact_alias(instances: &Instances, kind: &str, id: &str) -> Option<String> {
    if instances.is_empty() {
        return None;
    }
    let key = MachineKey::parse(kind, id)?;
    if instances.contains_key(key.prefix) {
        return None;
    }
    let mut matches = instances
        .iter()
        .filter(|(_, provider)| provider.as_str() == key.prefix)
        .map(|(inst, _)| inst.as_str());
    let only = matches.next()?;
    matches.next().is_none().then(|| key.with(only))
}

#[derive(Debug, PartialEq, Eq)]
enum Binding<'a> {
    Exact,
    Unique(&'a str),
    Uncertain(Vec<&'a str>),
}

/// An instance-qualified holder stays exact, even if its ID is also a kind.
/// A legacy key is safe to alias only if its spelling and any previous
/// binding still agree. Never silently reassign a lease after reconfiguration.
fn resolve<'a>(
    instances: &'a Instances,
    prefix: &'a str,
    bound: Option<&'a (String, String)>,
) -> Binding<'a> {
    if let Some((id, provider)) = bound
        && instances.get(id) == Some(provider)
    {
        if id == prefix {
            return Binding::Exact;
        }
        if provider == prefix && !instances.contains_key(prefix) {
            return Binding::Unique(id);
        }
    }
    let mut ids: Vec<_> = instances
        .iter()
        .filter(|(id, kind)| kind.as_str() == prefix || id.as_str() == prefix)
        .map(|(id, _)| id.as_str())
        .collect();
    if let Some((id, _)) = bound {
        for name in [prefix, id.as_str()] {
            if !ids.contains(&name) {
                ids.push(name);
            }
        }
    } else if let [id] = ids.as_slice()
        && instances.get(*id).is_some_and(|p| p == prefix)
    {
        return Binding::Unique(id);
    }
    Binding::Uncertain(ids)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Prior {
    held: String,
    holder: OperationId,
    targets: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Aliases {
    by_lease: BTreeMap<LeaseId, Prior>,
    by_name: BTreeMap<ResourceKind, BTreeMap<String, Vec<LeaseId>>>,
}

impl Aliases {
    fn link(&mut self, lease: &Lease, targets: Vec<String>) {
        let names = self.by_name.entry(lease.resource.kind).or_default();
        for name in &targets {
            names.entry(name.clone()).or_default().push(lease.id);
        }
        self.by_lease.insert(
            lease.id,
            Prior {
                held: lease.resource.id.clone(),
                holder: lease.holder,
                targets,
            },
        );
    }

    pub(super) fn released(&mut self, lease: &Lease) {
        if let Some(binding) = self.by_lease.remove(&lease.id)
            && let Some(map) = self.by_name.get_mut(&lease.resource.kind)
        {
            for target in binding.targets {
                if let Some(ids) = map.get_mut(&target) {
                    ids.retain(|id| *id != lease.id);
                    if ids.is_empty() {
                        map.remove(&target);
                    }
                }
            }
            if map.is_empty() {
                self.by_name.remove(&lease.resource.kind);
            }
        }
    }

    fn get(&self, kind: ResourceKind, id: &str) -> Option<(&[LeaseId], &Prior)> {
        let ids = self.by_name.get(&kind)?.get(id)?;
        Some((ids, self.by_lease.get(ids.first()?)?))
    }

    pub(super) fn conflict(&self, resource: &ResourceRef) -> Option<LeaseError> {
        let (ids, prior) = self.get(resource.kind, &resource.id)?;
        if ids.len() == 1 && prior.targets.len() == 1 && prior.held != resource.id {
            return None;
        }
        Some(LeaseError::Held {
            resource: resource.clone(),
            holder: prior.holder,
            lease: *ids.first()?,
        })
    }
}

pub(super) fn remember(
    conn: &rusqlite::Connection,
    id: LeaseId,
    instance: &str,
    provider: &str,
) -> Result<(), StoreError> {
    conn.prepare_cached(
        "INSERT INTO machine_lease_instances (lease,instance,provider) VALUES (?1,?2,?3)",
    )?
    .execute((id.to_string(), instance, provider))?;
    Ok(())
}

pub(super) fn identity<'a>(
    instances: &'a Instances,
    resource: &ResourceRef,
) -> Option<(&'a String, &'a String)> {
    instances.get_key_value(MachineKey::of(resource)?.prefix)
}

impl LeaseTable {
    pub(crate) fn open(
        store: &mut Store,
        reader: &rusqlite::Connection,
        instances: &Arc<Instances>,
    ) -> Result<Self, StoreError> {
        if instances.is_empty() {
            return Self::load(reader);
        }
        store.ensure_auxiliary("machine_lease_instances", DDL, |_| Ok(()))?;
        workspaces::ensure(store)?;
        let mut pins = Vec::new();
        let table = Self::load_bound(reader, Some(instances), &mut pins)?;
        if !pins.is_empty() {
            store.full(|tx| {
                for (id, instance, provider) in &pins {
                    remember(tx, *id, instance, provider)?;
                }
                Ok(())
            })?;
        }
        Ok(table)
    }

    /// Rollback re-reads both leases and the active instance bindings.
    pub(crate) fn reload(&mut self, conn: &rusqlite::Connection) -> Result<(), StoreError> {
        let mut table = Self::load_bound(conn, Some(&self.instances), &mut Vec::new())?;
        table.workspace_names = self.workspace_names.clone();
        *self = table;
        Ok(())
    }

    // When a legacy owner is still live, its key stays in use. Its one
    // unambiguous modern name may already have a higher released or active fence.
    pub(super) fn active_alias(&self, kind: ResourceKind, id: &str) -> Option<&str> {
        if self.aliases.by_lease.is_empty() {
            return None;
        }
        let owner = self.state.holder(kind, id)?;
        let mut others = self
            .aliases
            .by_lease
            .get(&owner.id)?
            .targets
            .iter()
            .map(String::as_str)
            .filter(|other| *other != id);
        let only = others.next()?;
        others.next().is_none().then_some(only)
    }

    pub(super) fn bind(
        &mut self,
        conn: &rusqlite::Connection,
        instances: &Arc<Instances>,
        pins: &mut Vec<(LeaseId, String, String)>,
    ) -> Result<(), StoreError> {
        self.instances = instances.clone();
        let mut statement =
            conn.prepare("SELECT lease,instance,provider FROM machine_lease_instances")?;
        let mut bindings = BTreeMap::<LeaseId, (String, String)>::new();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            bindings.insert(id.parse().map_err(corrupt)?, (row.get(1)?, row.get(2)?));
        }
        for lease in self
            .state
            .all()
            .filter(|l| l.under.is_none() && l.mode != Mode::CompatibleRead)
        {
            let Some(key) = MachineKey::of(&lease.resource) else {
                continue;
            };
            let bound = bindings.get(&lease.id);
            let targets = match resolve(instances, key.prefix, bound) {
                Binding::Exact => continue,
                Binding::Unique(id) => {
                    if bound.is_none() {
                        pins.push((lease.id, id.to_owned(), key.prefix.to_owned()));
                    }
                    if id == key.prefix {
                        continue;
                    }
                    let target = key.with(id);
                    // A rolled-back daemon can take the old kind key while a
                    // modern owner still holds the exact key. Neither may
                    // authorise work for the other. Keep both records visible.
                    if self.state.holder(lease.resource.kind, &target).is_some() {
                        vec![lease.resource.id.clone(), target]
                    } else {
                        vec![target]
                    }
                }
                Binding::Uncertain(ids) => ids.into_iter().map(|id| key.with(id)).collect(),
            };
            if !targets.is_empty() {
                self.aliases.link(lease, targets);
            }
        }
        Ok(())
    }

    pub(crate) fn held_key<'a>(&'a self, kind: ResourceKind, id: &'a str) -> &'a str {
        let id = if kind == ResourceKind::Workspace {
            self.workspace_names.canonical(id)
        } else {
            id
        };
        match self.aliases.get(kind, id) {
            Some(([_], prior)) if prior.targets.len() == 1 => &prior.held,
            _ => id,
        }
    }

    pub(crate) fn held_key_owned(&self, kind: ResourceKind, id: String) -> String {
        let stored = self.held_key(kind, &id);
        if stored == id { id } else { stored.to_owned() }
    }

    pub(crate) fn check_legacy(&self, resource: &ResourceRef) -> Result<(), Refusal> {
        if resource.kind == ResourceKind::Workspace {
            self.workspace_names.check(&resource.id)?;
        }
        if let Some(error) = self.aliases.conflict(resource) {
            return Err(Refusal::new(
                Code::LeaseHeld,
                crate::reason::SW_LEASE_HELD,
                format!(
                    "ambiguous pre-upgrade lease: {error}; resolve the prior holder before using this machine"
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::test_runner::{Config, RngSeed, TestRunner};

    #[test]
    fn lease_binding_matches_an_independent_owner_set() {
        let seed = 12345678;
        let mut runner = TestRunner::new(Config {
            cases: 1000,
            rng_seed: RngSeed::Fixed(seed),
            failure_persistence: None,
            ..Config::default()
        });
        let ids = ["boat", "emu", "side", "third"];
        let worlds = (proptest::array::uniform4(0u8..3), 0usize..4, 0u8..3);
        let check = |(flags, chosen, state): ([u8; 4], usize, u8)| {
            // 0 is absent, 1 serves the old kind and 2 serves another kind.
            let configured: Instances = ids
                .iter()
                .zip(flags)
                .filter(|(_, flag)| *flag != 0)
                .map(|(id, flag)| {
                    let kind = if flag == 1 { "boat" } else { "other" };
                    (id.to_string(), kind.to_owned())
                })
                .collect();
            let pin = match state {
                1 => Some((ids[chosen].to_owned(), "boat".to_owned())),
                2 => Some(("boat".to_owned(), "other".to_owned())),
                _ => None,
            };
            let known = match state {
                1 if flags[chosen] == 1 && (chosen == 0 || flags[0] == 0) => Some(ids[chosen]),
                2 if flags[0] == 2 => Some("boat"),
                0 if flags[0] != 2 && flags.iter().filter(|f| **f == 1).count() == 1 => ids
                    .into_iter()
                    .zip(flags)
                    .find_map(|(id, f)| (f == 1).then_some(id)),
                _ => None,
            };
            let actual = match resolve(&configured, "boat", pin.as_ref()) {
                Binding::Exact => Some("boat"),
                Binding::Unique(id) => Some(id),
                Binding::Uncertain(affected) => {
                    for (n, flag) in flags.into_iter().enumerate() {
                        if flag == 1 || (n == 0 && flag != 0) {
                            proptest::prop_assert!(affected.contains(&ids[n]));
                        }
                    }
                    None
                }
            };
            proptest::prop_assert_eq!(actual, known);
            Ok(())
        };
        runner.run(&worlds, check).unwrap_or_else(|err| {
            panic!("seed {seed}, cargo test -p sw-kernel --lib lease_binding_matches_an_independent_owner_set: {err}")
        });
    }

    #[test]
    fn only_the_machine_prefix_changes_for_prior_fences() {
        let ids = Instances::from([("emu".to_owned(), "boat".to_owned())]);
        for (kind, key, old) in [
            ("resource", "emu/box", Some("boat/box")),
            (
                "resource",
                "ctx:work/slot:emu/box#http",
                Some("ctx:work/slot:boat/box#http"),
            ),
            (
                "workspace",
                "ctx:work/ws:emu/box#repo/emu/x",
                Some("ctx:work/ws:boat/box#repo/emu/x"),
            ),
            ("workspace", "ws:emu/box#repo", Some("ws:boat/box#repo")),
            ("workflow", "emu/box", Some("boat/box")),
            ("workflow", "ctx:team/emu/box", None),
            ("workflow", "emu/box/task", None),
            ("device", "emu/box", None),
            ("resource", "enroll:emu/box", None),
            ("resource", "other/box", None),
        ] {
            assert_eq!(previous(&ids, kind, key).as_deref(), old, "{kind} {key}");
        }
    }
}
