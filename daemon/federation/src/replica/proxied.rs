//! The proxied Operation journal index kept by each [`super::Replica`].

use std::collections::BTreeMap;

use sw_kernel::{Body, ContextId, Entry, OperationId, Seq};

/// The journals of the Operations this daemon carried to the authority under a proxy.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Proxied {
    journals: BTreeMap<OperationId, Vec<Entry>>,
}

/// Whether `entry` is the acceptance of an Operation the daemon `me` carried here.
fn carried_by(entry: &Entry, me: &str) -> bool {
    match &entry.body {
        Body::Accepted(accepted) => accepted
            .delegation
            .as_ref()
            .and_then(|d| d.proxy.as_ref())
            .is_some_and(|p| p.via.to_string() == me),
        _ => false,
    }
}

impl Proxied {
    /// Takes `entry` when it accepts an Operation `me` carried, or belongs to one held;
    /// answers whether it did.
    pub(super) fn take(&mut self, entry: &Entry, me: &str) -> bool {
        let held = self.journals.contains_key(&entry.operation);
        if !held && !carried_by(entry, me) {
            return false;
        }
        let journal = self.journals.entry(entry.operation).or_default();
        if !journal.iter().any(|e| e.seq == entry.seq) {
            journal.push(entry.clone());
            journal.sort_by_key(|e| e.seq);
        }
        true
    }

    /// Applies a compaction's tombstone to the journal of `operation`: the entries it
    /// deleted leave it, and the Operation leaves the index once its acceptance has.
    pub(super) fn tombstone(
        &mut self,
        operation: OperationId,
        deleted: impl Fn(Seq) -> bool,
    ) -> bool {
        let Some(journal) = self.journals.get_mut(&operation) else {
            return false;
        };
        journal.retain(|e| !deleted(e.seq));
        if !journal.iter().any(|e| matches!(e.body, Body::Accepted(_))) {
            self.journals.remove(&operation);
        } else if journal.capacity() > journal.len().saturating_mul(4).max(32) {
            journal.shrink_to(journal.len().max(16));
        }
        true
    }

    /// The journal held of `operation`.
    pub fn journal(&self, operation: OperationId) -> Option<&[Entry]> {
        self.journals.get(&operation).map(Vec::as_slice)
    }

    /// Every Operation held, with its journal.
    pub fn all(&self) -> impl Iterator<Item = (&OperationId, &[Entry])> {
        self.journals.iter().map(|(id, j)| (id, j.as_slice()))
    }

    /// The [`ContextId`] recorded on `operation`'s acceptance entry, if held.
    pub fn context_of(&self, operation: OperationId) -> Option<&ContextId> {
        self.journals
            .get(&operation)?
            .iter()
            .find_map(|e| match &e.body {
                Body::Accepted(a) => Some(&a.context),
                _ => None,
            })
    }

    fn find_by_key(
        &self,
        context: Option<&ContextId>,
        parent: Option<OperationId>,
        principal: &str,
        key: &str,
    ) -> Option<OperationId> {
        self.journals.iter().find_map(|(id, journal)| {
            let accepted = journal.iter().find_map(|e| match &e.body {
                Body::Accepted(a) => Some(a),
                _ => None,
            })?;
            let recorded = journal.iter().find_map(|e| match &e.body {
                Body::Intent(i) => Some(i),
                _ => None,
            })?;
            let same = accepted.key.as_str() == key
                && context.is_none_or(|ctx| accepted.context == *ctx)
                && recorded.parent == parent
                && (parent.is_some() || accepted.principal.to_string() == principal);
            same.then_some(*id)
        })
    }

    /// The Operation held under `key`, under `parent` for a remote child or as a root
    /// Intent of `principal` in `context`.
    pub fn by_key_in_context(
        &self,
        context: &ContextId,
        parent: Option<OperationId>,
        principal: &str,
        key: &str,
    ) -> Option<OperationId> {
        self.find_by_key(Some(context), parent, principal, key)
    }

    /// The Operation held under `key`, under `parent` for a remote child or as a root
    /// Intent of `principal`.
    pub fn by_key(
        &self,
        parent: Option<OperationId>,
        principal: &str,
        key: &str,
    ) -> Option<OperationId> {
        self.find_by_key(None, parent, principal, key)
    }

    /// Holds a journal as the store kept it.
    pub fn restore(&mut self, operation: OperationId, entries: Vec<Entry>) {
        self.journals.insert(operation, entries);
    }
}
