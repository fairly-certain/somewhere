//! A workspace's snapshots outlive its writer. Keep their instance binding
//! alongside the log, independently of the active lease table.

use super::{Binding, LeaseId, LeaseTable, MachineKey, ResourceKind, Store, StoreError, resolve};
use crate::error::{Code, Refusal};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn ensure(store: &mut Store) -> Result<(), StoreError> {
    store.ensure_auxiliary(
        "machine_workspace_instances",
        "CREATE TABLE machine_workspace_instances (
        workspace TEXT PRIMARY KEY, instance TEXT NOT NULL, provider TEXT NOT NULL
    ) STRICT;",
        |_| Ok(()),
    )?;
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WorkspaceNames {
    pub(crate) renamed: BTreeMap<String, String>,
    pub(crate) blocked: BTreeSet<String>,
}

impl WorkspaceNames {
    pub(crate) fn check(&self, id: &str) -> Result<(), Refusal> {
        if self.blocked.contains(id) {
            return Err(Refusal::new(
                Code::LeaseHeld,
                crate::reason::SW_LEASE_HELD,
                format!("the workspace history of {id} has no unambiguous machine instance"),
            ));
        }
        Ok(())
    }

    pub(crate) fn canonical<'a>(&'a self, id: &'a str) -> &'a str {
        if self.blocked.contains(id) {
            return id;
        }
        self.renamed.get(id).map_or(id, String::as_str)
    }
}

impl LeaseTable {
    /// Record the writer's proven identity in the transaction that appends the
    /// step. A later release removes the lease binding, never this one.
    pub(crate) fn record_workspace(
        &self,
        tx: &rusqlite::Connection,
        lease: LeaseId,
        workspace: &str,
    ) -> Result<(), StoreError> {
        if !self.instances.is_empty() {
            tx.prepare_cached(
                "INSERT INTO machine_workspace_instances (workspace,instance,provider)
                SELECT ?1,instance,provider FROM machine_lease_instances WHERE lease=?2
                ON CONFLICT(workspace) DO NOTHING",
            )?
            .execute((workspace, lease.to_string()))?;
        }
        Ok(())
    }

    /// The journal is immutable. Translate only the in-memory fold. A live old
    /// writer can still commit its first step after restart under its old key.
    pub(crate) fn workspace_names<'a>(
        &self,
        store: &mut Store,
        workspaces: impl Iterator<Item = &'a String>,
    ) -> Result<WorkspaceNames, StoreError> {
        use rusqlite::OptionalExtension;
        let mut names = WorkspaceNames::default();
        if self.instances.is_empty() {
            return Ok(names);
        }
        for lease in self
            .state
            .all()
            .filter(|l| l.resource.kind == ResourceKind::Workspace)
        {
            if let Some(prior) = self.aliases.by_lease.get(&lease.id)
                && let [target] = prior.targets.as_slice()
                && target != &prior.held
            {
                names.renamed.insert(prior.held.clone(), target.clone());
            }
        }
        let mut keys = workspaces.peekable();
        if keys.peek().is_none() {
            return Ok(names);
        }
        let reader = store.reader()?;
        let mut stmt = reader.prepare(
            "SELECT instance,provider FROM machine_workspace_instances WHERE workspace=?1",
        )?;
        let mut pins = Vec::new();
        for raw in keys {
            let Some(key) = MachineKey::parse("workspace", raw) else {
                continue;
            };
            let pin = stmt
                .query_row([raw], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            match resolve(&self.instances, key.prefix, pin.as_ref()) {
                Binding::Exact => {}
                Binding::Unique(id) => {
                    if pin.is_none() {
                        pins.push((raw, id.to_owned(), key.prefix));
                    }
                    if id != key.prefix {
                        names.renamed.insert(raw.clone(), key.with(id));
                    }
                }
                Binding::Uncertain(ids) => {
                    if !ids.is_empty() {
                        names.blocked.insert(raw.clone());
                        names.blocked.extend(ids.into_iter().map(|id| key.with(id)));
                    }
                }
            }
        }
        if !pins.is_empty() {
            store.full(|tx| {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO machine_workspace_instances (workspace,instance,provider)
                     VALUES (?1,?2,?3)",
                )?;
                for binding in pins {
                    stmt.execute(binding)?;
                }
                Ok(())
            })?;
        }
        Ok(names)
    }
}
