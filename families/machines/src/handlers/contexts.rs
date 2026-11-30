//! Durable per-machine context bindings (`machine-contexts.json`) with atomic multi-key removal
//! and crash/retry alias recovery via durably staged `pending_removals` and fail-closed
//! `machines` View scans.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::PoisonError;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_compute::InstanceId;
use sw_kernel_types::{Budget, ContextId, EffectError, ViewRequest};

use crate::handlers::instances::{Instances, refused};
use crate::row::MachineRow;

/// Instance-scoped binding key (`instance:<instance>/<bare_name>`) stored in a namespace
/// disjoint from `<kind>/<bare_name>` so two instances of the same kind (including an instance
/// whose ID equals its kind, e.g. `boat` and `boat-forge-dev`) never collide.
pub(crate) fn instance_context_key(instance: &InstanceId, bare_name: &str) -> String {
    format!("instance:{instance}/{bare_name}")
}

/// Instance-scoped `pending_removals` key (`<instance>::<qualified>`).
pub(crate) fn pending_scope_key(instance: &InstanceId, qualified: &str) -> String {
    format!("{instance}::{qualified}")
}

/// Result of scanning the durable `machines` View for one `(instance, qualified)` target.
#[derive(Debug, Clone, Default)]
pub(crate) struct ViewAliasScan {
    pub(crate) found_for_instance: bool,
    pub(crate) aliases: Vec<String>,
    pub(crate) has_sibling_row: bool,
    pub(crate) sibling_context: Option<String>,
}

/// Durable envelope stored in `machine-contexts.json`.
///
/// Backward-compatible with legacy flat `BTreeMap<String, String>` files on load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PersistedMachineContexts {
    #[serde(default)]
    pub(crate) bindings: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) pending_removals: BTreeMap<String, Vec<String>>,
}

/// In-memory wrapper around [`PersistedMachineContexts`] that separates disk-backed `persisted`
/// cache from genuinely pending `unsaved` mutations, and remembers any read/decode failure so
/// mutating operations fail closed until the file is readable and reloaded.
#[derive(Debug, Clone, Default)]
pub(crate) struct MachineContextsState {
    pub(crate) persisted: PersistedMachineContexts,
    pub(crate) unsaved: PersistedMachineContexts,
    pub(crate) load_error: Option<String>,
}

impl Instances {
    fn load_machine_contexts_checked(
        path: Option<&PathBuf>,
    ) -> Result<PersistedMachineContexts, String> {
        let Some(p) = path else {
            return Ok(PersistedMachineContexts::default());
        };
        let bytes = match std::fs::read(p) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PersistedMachineContexts::default());
            }
            Err(err) => {
                return Err(format!(
                    "failed to read existing machine contexts file {}: {err}",
                    p.display()
                ));
            }
        };
        if let Ok(envelope) = serde_json::from_slice::<PersistedMachineContexts>(&bytes) {
            return Ok(envelope);
        }
        serde_json::from_slice::<BTreeMap<String, String>>(&bytes)
            .map(|bindings| PersistedMachineContexts {
                bindings,
                pending_removals: BTreeMap::new(),
            })
            .map_err(|err| {
                format!(
                    "failed to decode existing machine contexts file {}: {err}",
                    p.display()
                )
            })
    }

    pub(crate) fn load_machine_contexts(path: Option<&PathBuf>) -> MachineContextsState {
        match Self::load_machine_contexts_checked(path) {
            Ok(persisted) => MachineContextsState {
                persisted,
                unsaved: PersistedMachineContexts::default(),
                load_error: None,
            },
            Err(err) => {
                tracing::warn!(error = %err, "machine contexts file could not be loaded on startup; mutating deletes will fail closed until readable");
                MachineContextsState {
                    persisted: PersistedMachineContexts::default(),
                    unsaved: PersistedMachineContexts::default(),
                    load_error: Some(err),
                }
            }
        }
    }

    /// Migrates unambiguous legacy R12 `<instance>/<bare_name>` keys (where `<instance>` is a
    /// registered instance ID distinct from all registered provider kinds) into the disjoint
    /// `instance:<instance>/<bare_name>` namespace, and preserves same-as-kind `<kind>/<bare_name>`
    /// bindings under `instance:<id>/<bare_name>` when they differ from migrated siblings.
    fn normalize_legacy_instance_keys(&self, persisted: &mut PersistedMachineContexts) -> bool {
        let all_kinds: BTreeSet<&str> = self.by_id.values().map(|s| s.kind.as_str()).collect();
        let legacy: Vec<(String, String, String, String, String)> = persisted
            .bindings
            .iter()
            .filter_map(|(k, v)| {
                let (prefix, bare) = k.split_once('/').filter(|_| !k.starts_with("instance:"))?;
                let (id, served) = self
                    .by_id
                    .iter()
                    .find(|(id, _)| id.as_str() == prefix && !all_kinds.contains(prefix))?;
                Some((
                    k.clone(),
                    instance_context_key(id, bare),
                    v.clone(),
                    served.kind.as_str().to_owned(),
                    bare.to_owned(),
                ))
            })
            .collect();
        let mut changed = false;
        let mut migrated: BTreeSet<(String, String)> = BTreeSet::new();
        for (old_key, new_key, ctx, kind, bare) in legacy {
            persisted.bindings.remove(&old_key);
            persisted.bindings.entry(new_key).or_insert(ctx);
            migrated.insert((kind, bare));
            changed = true;
        }
        let mut backfill: Vec<(String, String)> = Vec::new();
        for (id, served) in self
            .by_id
            .iter()
            .filter(|(i, s)| i.as_str() == s.kind.as_str())
        {
            let prefix = format!("{}/", served.kind);
            for (k, shared_ctx) in &persisted.bindings {
                let Some(bare) = k.strip_prefix(&prefix) else {
                    continue;
                };
                let inst_key = instance_context_key(id, bare);
                if persisted.bindings.contains_key(&inst_key)
                    || !migrated.contains(&(served.kind.as_str().to_owned(), bare.to_owned()))
                {
                    continue;
                }
                let (mut any, mut matched) = (false, false);
                for (o, _) in self
                    .by_id
                    .iter()
                    .filter(|(o, s)| *o != id && s.kind == served.kind)
                {
                    if let Some(ctx) = persisted.bindings.get(&instance_context_key(o, bare)) {
                        any = true;
                        matched |= ctx == shared_ctx;
                    }
                }
                if any && !matched {
                    backfill.push((inst_key, shared_ctx.clone()));
                }
            }
        }
        for (inst_key, ctx) in backfill {
            persisted.bindings.insert(inst_key, ctx);
            changed = true;
        }
        changed
    }

    /// Re-reads and validates `machine-contexts.json` on disk whenever a path is configured,
    /// catching post-startup corruption or out-of-band edits before any empty-map shortcut.
    /// Never merges stale previously-loaded `persisted` cache over a freshly repaired file;
    /// only merges genuinely pending `unsaved` mutations and persists them BEFORE clearing
    /// `unsaved` and `load_error`.
    fn ensure_loaded_locked(&self, guard: &mut MachineContextsState) -> Result<(), EffectError> {
        if self.machine_contexts_path.is_none() {
            self.normalize_legacy_instance_keys(&mut guard.persisted);
            return Ok(());
        }
        match Self::load_machine_contexts_checked(self.machine_contexts_path.as_ref()) {
            Ok(mut fresh) => {
                let mut merged = self.normalize_legacy_instance_keys(&mut fresh);
                for (k, v) in &guard.unsaved.bindings {
                    if fresh.bindings.get(k) != Some(v) {
                        fresh.bindings.insert(k.clone(), v.clone());
                        merged = true;
                    }
                }
                for (k, aliases) in &guard.unsaved.pending_removals {
                    let entry = fresh.pending_removals.entry(k.clone()).or_default();
                    for alias in aliases {
                        if !entry.iter().any(|existing| existing == alias) {
                            entry.push(alias.clone());
                            merged = true;
                        }
                    }
                }
                if merged && let Err(err) = self.persist_machine_contexts_locked(&fresh) {
                    return Err(refused(sw_compute::reason::SW_PROVIDER_FAILED, err));
                }
                guard.persisted = fresh;
                guard.unsaved = PersistedMachineContexts::default();
                guard.load_error = None;
                Ok(())
            }
            Err(err) => {
                guard.load_error = Some(err.clone());
                Err(refused(sw_compute::reason::SW_PROVIDER_FAILED, err))
            }
        }
    }

    fn persist_machine_contexts_locked(
        &self,
        state: &PersistedMachineContexts,
    ) -> Result<(), String> {
        let Some(path) = &self.machine_contexts_path else {
            return Ok(());
        };
        let bytes = match serde_json::to_vec(state) {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to serialize machine contexts"
                );
                return Err(format!(
                    "failed to serialize machine contexts for {}: {err}",
                    path.display()
                ));
            }
        };
        if let Some(parent) = path.parent()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            tracing::warn!(
                path = %parent.display(),
                error = %err,
                "failed to create machine contexts directory"
            );
            return Err(format!(
                "failed to create machine contexts directory {}: {err}",
                parent.display()
            ));
        }
        if let Err(err) = sw_store::durable::replace(path, &bytes) {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "failed to persist machine contexts"
            );
            return Err(format!(
                "failed to persist machine contexts to {}: {err}",
                path.display()
            ));
        }
        Ok(())
    }

    fn record_machine_context_keys(
        &self,
        keys: &[String],
        context: &str,
    ) -> Result<(), EffectError> {
        let trimmed = context.trim();
        if trimmed.is_empty() || trimmed == "default" {
            return Ok(());
        }
        let mut guard = self
            .machine_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.ensure_loaded_locked(&mut guard)?;
        let mut next = guard.persisted.clone();
        let mut changed = false;
        for key in keys {
            if !key.is_empty() && next.bindings.get(key).map(String::as_str) != Some(trimmed) {
                next.bindings.insert(key.clone(), trimmed.to_owned());
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        if let Err(err) = self.persist_machine_contexts_locked(&next) {
            return Err(refused(
                sw_compute::reason::SW_PROVIDER_FAILED,
                format!("failed to persist context binding for {keys:?}: {err}"),
            ));
        }
        guard.persisted = next;
        Ok(())
    }

    /// Persists `<instance>/<bare_name>` and `<kind>/<bare_name>` context bindings atomically.
    pub(crate) fn record_machine_context_for_instance(
        &self,
        instance: &InstanceId,
        bare_name: &str,
        qualified_machine: &str,
        context: &str,
    ) -> Result<(), EffectError> {
        let keys = [
            instance_context_key(instance, bare_name),
            qualified_machine.to_owned(),
        ];
        self.record_machine_context_keys(&keys, context)
    }

    #[cfg(test)]
    pub(crate) fn record_machine_context(
        &self,
        qualified_machine: &str,
        context: &str,
    ) -> Result<(), EffectError> {
        self.record_machine_context_keys(&[qualified_machine.to_owned()], context)
    }

    /// Validates on-disk `machine-contexts.json` and reports
    /// `(has_any_bindings, has_pending_for_instance_qualified)`.
    pub(crate) fn context_store_presence(
        &self,
        instance: &InstanceId,
        qualified: &str,
    ) -> Result<(bool, bool), EffectError> {
        let mut guard = self
            .machine_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.ensure_loaded_locked(&mut guard)?;
        let scope_key = pending_scope_key(instance, qualified);
        Ok((
            !guard.persisted.bindings.is_empty(),
            guard.persisted.pending_removals.contains_key(&scope_key),
        ))
    }

    /// Durably stages resource aliases (`resource.id`, `external_id`, etc.) scoped to
    /// `(instance, qualified)` inside `machine-contexts.json` BEFORE deleting the resource.
    pub(crate) fn stage_pending_context_aliases(
        &self,
        instance: &InstanceId,
        qualified: &str,
        aliases: &[String],
    ) -> Result<(), EffectError> {
        let mut guard = self
            .machine_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.ensure_loaded_locked(&mut guard)?;
        let filtered: Vec<String> = aliases.iter().filter(|a| !a.is_empty()).cloned().collect();
        if filtered.is_empty() {
            return Ok(());
        }
        let scope_key = pending_scope_key(instance, qualified);
        if guard.persisted.bindings.is_empty()
            && !guard.persisted.pending_removals.contains_key(&scope_key)
        {
            return Ok(());
        }
        let mut next = guard.persisted.clone();
        let entry = next.pending_removals.entry(scope_key).or_default();
        let mut changed = false;
        for alias in filtered {
            if !entry.iter().any(|existing| existing == &alias) {
                entry.push(alias);
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        if let Err(err) = self.persist_machine_contexts_locked(&next) {
            return Err(refused(
                sw_compute::reason::SW_PROVIDER_FAILED,
                format!(
                    "failed to durably stage context aliases for {instance}/{qualified}: {err}"
                ),
            ));
        }
        guard.persisted = next;
        Ok(())
    }

    /// Scans the durable `machines` View across `"default"` and every context in `bindings`,
    /// matching rows strictly by `(provider_instance == instance, machine == qualified)` while
    /// also detecting any sibling instance holding the same `qualified` name.
    pub(crate) async fn view_aliases_for_machine_with_presence(
        &self,
        instance: &InstanceId,
        qualified: &str,
    ) -> Result<ViewAliasScan, EffectError> {
        let Some(daemon) = self.daemon.get() else {
            return Ok(ViewAliasScan::default());
        };
        let mut contexts: BTreeSet<ContextId> = BTreeSet::new();
        contexts.insert(ContextId::default());
        {
            let guard = self
                .machine_contexts
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for ctx_str in guard.persisted.bindings.values() {
                if let Ok(ctx) = ctx_str.parse::<ContextId>() {
                    contexts.insert(ctx);
                }
            }
        }
        let mut scan = ViewAliasScan::default();
        for context in contexts {
            let mut offset = 0usize;
            loop {
                let page = daemon
                    .view(ViewRequest {
                        view: crate::VIEW.into(),
                        context: context.clone(),
                        budget: Budget {
                            rows: Some(256),
                            bytes: None,
                        },
                        offset,
                        ..ViewRequest::default()
                    })
                    .await
                    .map_err(|err| {
                        refused(
                            sw_compute::reason::SW_PROVIDER_FAILED,
                            format!(
                                "failed to read machines View in context {context} while purging context bindings for {qualified}: {err}"
                            ),
                        )
                    })?;
                let batch_len = page.rows.len();
                for row in page.rows {
                    let cur = row.get("current").unwrap_or(&row);
                    if cur.get("machine").and_then(Value::as_str) != Some(qualified) {
                        continue;
                    }
                    let row_pi = cur.get("provider_instance").and_then(Value::as_str);
                    if row_pi == Some(instance.as_str()) {
                        scan.found_for_instance = true;
                        if let Some(rid) = cur.pointer("/resource/id").and_then(Value::as_str)
                            && !rid.is_empty()
                        {
                            scan.aliases.push(rid.to_owned());
                        }
                        if let Some(ext) = cur
                            .pointer("/external_id")
                            .or_else(|| cur.pointer("/resource/external_id"))
                            .and_then(Value::as_str)
                            && !ext.is_empty()
                        {
                            scan.aliases.push(ext.to_owned());
                        }
                    } else {
                        scan.has_sibling_row = true;
                        if let Some(ctx) = cur
                            .get("context")
                            .and_then(Value::as_str)
                            .filter(|c| !c.is_empty() && *c != "default")
                        {
                            scan.sibling_context = Some(ctx.to_owned());
                        }
                    }
                }
                if page.omissions.continuation.is_none() || batch_len == 0 {
                    break;
                }
                offset = offset.saturating_add(batch_len);
            }
        }
        Ok(scan)
    }

    fn sibling_binding_context(
        &self,
        bindings: &BTreeMap<String, String>,
        instance: &InstanceId,
        bare_name: &str,
        qualified: &str,
    ) -> Option<String> {
        let target_kind = self
            .by_id
            .get(instance)
            .map(|s| s.kind.as_str())
            .or_else(|| qualified.split('/').next());
        for (other_id, served) in &self.by_id {
            if other_id == instance {
                continue;
            }
            if target_kind.is_some_and(|k| served.kind.as_str() != k) {
                continue;
            }
            if let Some(ctx) = bindings.get(&instance_context_key(other_id, bare_name)) {
                return Some(ctx.clone());
            }
        }
        None
    }

    /// Purges all context bindings and staged `pending_removals` belonging to `(instance, bare_name,
    /// qualified)` in one atomic durable write while preserving any sibling instance of the same
    /// kind that also holds `bare_name`.
    pub(crate) async fn purge_machine_contexts(
        &self,
        instance: &InstanceId,
        bare_name: &str,
        qualified: &str,
        extra_aliases: &[String],
    ) -> Result<(), EffectError> {
        let inst_key = instance_context_key(instance, bare_name);
        let scope_key = pending_scope_key(instance, qualified);
        let mut keys: BTreeSet<String> = BTreeSet::new();
        keys.insert(inst_key);
        for alias in extra_aliases {
            if !alias.is_empty() {
                keys.insert(alias.clone());
            }
        }
        let has_work = {
            let mut guard = self
                .machine_contexts
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.ensure_loaded_locked(&mut guard)?;
            if let Some(staged) = guard.persisted.pending_removals.get(&scope_key) {
                for alias in staged {
                    if !alias.is_empty() {
                        keys.insert(alias.clone());
                    }
                }
            }
            !guard.persisted.bindings.is_empty()
                || guard.persisted.pending_removals.contains_key(&scope_key)
                || guard.persisted.pending_removals.contains_key(qualified)
        };
        if !has_work {
            return Ok(());
        }
        let scan = self
            .view_aliases_for_machine_with_presence(instance, qualified)
            .await?;
        for alias in scan.aliases {
            keys.insert(alias);
        }
        let mut guard = self
            .machine_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.ensure_loaded_locked(&mut guard)?;
        let sibling_ctx = self
            .sibling_binding_context(&guard.persisted.bindings, instance, bare_name, qualified)
            .or(scan.sibling_context);
        let has_sibling = sibling_ctx.is_some() || scan.has_sibling_row;
        let mut next = guard.persisted.clone();
        let mut changed = false;
        if !has_sibling {
            if let Some(legacy_staged) = next.pending_removals.remove(qualified) {
                changed = true;
                for alias in legacy_staged {
                    if !alias.is_empty() {
                        keys.insert(alias);
                    }
                }
            }
            keys.insert(qualified.to_owned());
        }
        for key in &keys {
            if next.bindings.remove(key).is_some() {
                changed = true;
            }
        }
        if has_sibling {
            if let Some(ctx) = sibling_ctx {
                if next.bindings.get(qualified).map(String::as_str) != Some(ctx.as_str()) {
                    next.bindings.insert(qualified.to_owned(), ctx);
                    changed = true;
                }
            } else if next.bindings.remove(qualified).is_some() {
                changed = true;
            }
        }
        if next.pending_removals.remove(&scope_key).is_some() {
            changed = true;
        }
        if !changed {
            return Ok(());
        }
        if let Err(err) = self.persist_machine_contexts_locked(&next) {
            return Err(refused(
                sw_compute::reason::SW_PROVIDER_FAILED,
                format!("failed to remove persisted context bindings for {keys:?}: {err}"),
            ));
        }
        guard.persisted = next;
        Ok(())
    }

    pub(crate) fn enrich_machine_context(&self, row: &mut MachineRow) {
        let inst_key = format!("instance:{}/{}", row.provider_instance, row.fleet.name);
        if let Some(ctx) = &row.context {
            let _ = self.record_machine_context_keys(&[inst_key, row.machine.clone()], ctx);
        } else {
            let found = {
                let mut guard = self
                    .machine_contexts
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let _ = self.ensure_loaded_locked(&mut guard);
                if let Some(ctx) = guard.persisted.bindings.get(&inst_key) {
                    Some(ctx.clone())
                } else {
                    let other_owns = self.by_id.iter().any(|(other_id, served)| {
                        other_id.as_str() != row.provider_instance
                            && row.machine.starts_with(&format!("{}/", served.kind))
                            && guard
                                .persisted
                                .bindings
                                .contains_key(&instance_context_key(other_id, &row.fleet.name))
                    });
                    if other_owns {
                        None
                    } else {
                        guard.persisted.bindings.get(&row.machine).cloned()
                    }
                }
            };
            if let Some(ctx) = found {
                row.context = Some(ctx.clone());
                row.metadata.entry("sw.context".to_owned()).or_insert(ctx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::freshness::{FreshnessHandles, InventoryFreshness};
    use sw_compute::InstanceId;

    #[tokio::test]
    async fn purge_machine_contexts_fails_closed_when_daemon_view_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let contexts_path = dir.path().join("machine-contexts.json");
        std::fs::write(
            &contexts_path,
            r#"{"r6/view-err-box":"acme","r6:view-err-box":"acme","ext-view-err":"acme"}"#,
        )
        .expect("seed contexts");

        // Open and immediately stop a minimal daemon so `daemon.view(...)` returns an error
        // (channel closed) while `self.daemon.get()` is still `Some(...)`.
        let composer = sw_core::Composer::new();
        let slot = composer.family_daemon();
        let comp = composer.compose(1).expect("compose");
        let allow = sw_kernel::policy::Layer::parse(
            "allow",
            "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, effect: allow}\n",
        )
        .expect("layer");
        let policy = sw_kernel::policy::Policy {
            layers: vec![allow],
            ceilings: BTreeMap::new(),
            saved: sw_kernel::policy::Saved::new("approvals", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest("{}").expect("digest"),
        };
        let started = sw_core::driver::open(
            &comp,
            sw_core::driver::Open {
                path: &dir.path().join("stopped.db"),
                policy,
                kernel: sw_kernel::KernelConfig::default(),
                ids: Box::new(sw_kernel::RngIds::seeded(901)),
                clock: Arc::new(sw_compute::ManualClock::new(
                    "2026-11-28T11:00:00Z".parse().expect("ts"),
                )),
                runtime: tokio::runtime::Handle::current(),
                driver: sw_core::driver::DriverConfig::default(),
            },
        )
        .expect("open");
        started.daemon.stop();
        let _ = started.thread.join();

        let instances = Instances {
            host: InstanceId::new("local").expect("id"),
            host_name: "local".into(),
            by_id: BTreeMap::new(),
            daemon: slot,
            freshness: Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
            target_guestd_version: None,
            guestd_versions: std::sync::Mutex::new(BTreeMap::new()),
            machine_contexts: std::sync::Mutex::new(Instances::load_machine_contexts(Some(
                &contexts_path,
            ))),
            machine_contexts_path: Some(contexts_path.clone()),
        };

        let local = InstanceId::new("local").expect("id");
        let err = instances
            .purge_machine_contexts(&local, "view-err-box", "r6/view-err-box", &[])
            .await
            .expect_err("view failure must fail purge_machine_contexts closed");
        assert_eq!(err.reason, sw_compute::reason::SW_PROVIDER_FAILED);
        let on_disk = std::fs::read_to_string(&contexts_path).expect("read contexts");
        assert!(
            on_disk.contains("r6/view-err-box")
                && on_disk.contains("r6:view-err-box")
                && on_disk.contains("ext-view-err"),
            "failed view scan must leave persisted bindings intact rather than partially deleting: {on_disk}"
        );
    }

    #[tokio::test]
    async fn corrupt_or_unreadable_machine_contexts_fails_closed_until_repaired() {
        let dir = tempfile::tempdir().expect("tempdir");
        let contexts_path = dir.path().join("machine-contexts.json");
        std::fs::write(&contexts_path, "{corrupt json").expect("write corrupt");

        let local = InstanceId::new("local").expect("id");
        let instances = Instances {
            host: local.clone(),
            host_name: "local".into(),
            by_id: BTreeMap::new(),
            daemon: sw_core::Composer::new().family_daemon(),
            freshness: Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
            target_guestd_version: None,
            guestd_versions: std::sync::Mutex::new(BTreeMap::new()),
            machine_contexts: std::sync::Mutex::new(Instances::load_machine_contexts(Some(
                &contexts_path,
            ))),
            machine_contexts_path: Some(contexts_path.clone()),
        };

        // Even with an empty alias slice or empty in-memory map, both stage and purge MUST fail closed!
        let err_stage = instances
            .stage_pending_context_aliases(&local, "r6/corrupt-box", &[])
            .expect_err("corrupt file must fail stage_pending_context_aliases closed");
        assert_eq!(err_stage.reason, sw_compute::reason::SW_PROVIDER_FAILED);

        let err_purge = instances
            .purge_machine_contexts(&local, "corrupt-box", "r6/corrupt-box", &[])
            .await
            .expect_err("corrupt file must fail purge_machine_contexts closed");
        assert_eq!(err_purge.reason, sw_compute::reason::SW_PROVIDER_FAILED);

        // Unreadable file (0o000) also fails closed if running non-root.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unreadable = dir.path().join("unreadable.json");
            std::fs::write(&unreadable, r#"{"r6/secret-box":"acme"}"#).expect("seed");
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000))
                .expect("chmod 000");
            let is_unreadable = std::fs::read(&unreadable).is_err();
            if is_unreadable {
                let locked_instances = Instances {
                    host: local.clone(),
                    host_name: "local".into(),
                    by_id: BTreeMap::new(),
                    daemon: sw_core::Composer::new().family_daemon(),
                    freshness: Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
                    target_guestd_version: None,
                    guestd_versions: std::sync::Mutex::new(BTreeMap::new()),
                    machine_contexts: std::sync::Mutex::new(Instances::load_machine_contexts(
                        Some(&unreadable),
                    )),
                    machine_contexts_path: Some(unreadable.clone()),
                };
                assert_eq!(
                    locked_instances
                        .purge_machine_contexts(&local, "secret-box", "r6/secret-box", &[])
                        .await
                        .expect_err("unreadable file must fail closed")
                        .reason,
                    sw_compute::reason::SW_PROVIDER_FAILED
                );
                std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600))
                    .expect("chmod 600");
                locked_instances
                    .purge_machine_contexts(&local, "secret-box", "r6/secret-box", &[])
                    .await
                    .expect("repaired readable file must reload and purge cleanly");
                let after = std::fs::read_to_string(&unreadable).expect("read");
                assert!(!after.contains("r6/secret-box"), "binding leaked: {after}");
            } else {
                std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600))
                    .expect("chmod 600");
            }
        }

        // Repair corrupt JSON on disk -> same Instances reloads bindings and purges cleanly!
        std::fs::write(
            &contexts_path,
            r#"{"r6/corrupt-box":"acme","ext-corrupt":"acme","r6/keep":"acme"}"#,
        )
        .expect("repair");
        instances
            .stage_pending_context_aliases(&local, "r6/corrupt-box", &["ext-corrupt".to_owned()])
            .expect("stage succeeds after repair");
        instances
            .purge_machine_contexts(&local, "corrupt-box", "r6/corrupt-box", &[])
            .await
            .expect("purge succeeds after repair");
        let repaired = std::fs::read_to_string(&contexts_path).expect("read repaired");
        assert!(
            !repaired.contains("r6/corrupt-box")
                && !repaired.contains("ext-corrupt")
                && repaired.contains("r6/keep"),
            "repaired purge must drop target aliases and keep unrelated bindings: {repaired}"
        );
    }

    #[tokio::test]
    async fn post_startup_corruption_and_failed_merge_persist_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let contexts_path = dir.path().join("machine-contexts.json");
        let local = InstanceId::new("local").expect("id");

        // Start cleanly with NotFound (file does not exist yet -> load_error == None, bindings empty).
        let instances = Instances {
            host: local.clone(),
            host_name: "local".into(),
            by_id: BTreeMap::new(),
            daemon: sw_core::Composer::new().family_daemon(),
            freshness: Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
            target_guestd_version: None,
            guestd_versions: std::sync::Mutex::new(BTreeMap::new()),
            machine_contexts: std::sync::Mutex::new(Instances::load_machine_contexts(Some(
                &contexts_path,
            ))),
            machine_contexts_path: Some(contexts_path.clone()),
        };

        // Later, a corrupt file appears on disk: MUST NOT take empty-map shortcut!
        std::fs::write(&contexts_path, "{post-startup corrupt").expect("write corrupt");
        assert_eq!(
            instances
                .stage_pending_context_aliases(&local, "r11/later-box", &[])
                .expect_err("post-startup corruption must fail stage closed")
                .reason,
            sw_compute::reason::SW_PROVIDER_FAILED
        );
        assert_eq!(
            instances
                .purge_machine_contexts(&local, "later-box", "r11/later-box", &[])
                .await
                .expect_err("post-startup corruption must fail purge closed")
                .reason,
            sw_compute::reason::SW_PROVIDER_FAILED
        );
        assert_eq!(
            instances
                .record_machine_context("r11/later-box", "acme")
                .expect_err("post-startup corruption must fail record closed")
                .reason,
            sw_compute::reason::SW_PROVIDER_FAILED
        );

        // Now an out-of-band valid file appears on disk: ensure_loaded_locked reloads it!
        std::fs::write(
            &contexts_path,
            r#"{"r11/later-box":"acme","ext-later":"acme"}"#,
        )
        .expect("write valid out-of-band");
        instances
            .stage_pending_context_aliases(&local, "r11/later-box", &["ext-later".to_owned()])
            .expect("stage reloads out-of-band file");
        let staged = std::fs::read_to_string(&contexts_path).expect("read staged");
        assert!(staged.contains("pending_removals") && staged.contains("ext-later"));
        instances
            .purge_machine_contexts(&local, "later-box", "r11/later-box", &[])
            .await
            .expect("purge removes out-of-band bindings");
        let after = std::fs::read_to_string(&contexts_path).expect("read after");
        assert!(!after.contains("r11/later-box") && !after.contains("ext-later"));

        // Verify ensure_loaded_locked refuses to clear load_error when merging unsaved fails to persist!
        let blocked_dir = dir.path().join("ro");
        std::fs::create_dir_all(&blocked_dir).expect("mkdir ro");
        let blocked_path = blocked_dir.join("contexts.json");
        std::fs::write(&blocked_path, "{}").expect("seed valid");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o555))
                .expect("chmod 555");
            let ro_blocks = std::fs::File::create(blocked_dir.join("probe")).is_err();
            if ro_blocks {
                let ro_instances = Instances {
                    host: local.clone(),
                    host_name: "local".into(),
                    by_id: BTreeMap::new(),
                    daemon: sw_core::Composer::new().family_daemon(),
                    freshness: Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
                    target_guestd_version: None,
                    guestd_versions: std::sync::Mutex::new(BTreeMap::new()),
                    machine_contexts: std::sync::Mutex::new(MachineContextsState {
                        persisted: PersistedMachineContexts::default(),
                        unsaved: PersistedMachineContexts {
                            bindings: BTreeMap::from([("r11/mem-only".into(), "acme".into())]),
                            pending_removals: BTreeMap::new(),
                        },
                        load_error: Some("startup err".into()),
                    }),
                    machine_contexts_path: Some(blocked_path.clone()),
                };
                assert_eq!(
                    ro_instances
                        .stage_pending_context_aliases(&local, "r11/mem-only", &[])
                        .expect_err("failed merge persist must fail closed")
                        .reason,
                    sw_compute::reason::SW_PROVIDER_FAILED
                );
                assert!(
                    ro_instances
                        .machine_contexts
                        .lock()
                        .unwrap()
                        .load_error
                        .is_some(),
                    "load_error must remain set when merge persistence fails"
                );
            }
            std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 755");
        }
    }

    #[tokio::test]
    async fn transient_corruption_repair_does_not_overwrite_beta_with_cached_acme() {
        let dir = tempfile::tempdir().expect("tempdir");
        let contexts_path = dir.path().join("machine-contexts.json");
        let local = InstanceId::new("local").expect("id");

        // 1. Start with `boat/box -> acme` on disk so the daemon caches `acme` in `persisted`.
        std::fs::write(&contexts_path, r#"{"boat/box":"acme"}"#).expect("seed acme");
        let instances = Instances {
            host: local.clone(),
            host_name: "local".into(),
            by_id: BTreeMap::new(),
            daemon: sw_core::Composer::new().family_daemon(),
            freshness: Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
            target_guestd_version: None,
            guestd_versions: std::sync::Mutex::new(BTreeMap::new()),
            machine_contexts: std::sync::Mutex::new(Instances::load_machine_contexts(Some(
                &contexts_path,
            ))),
            machine_contexts_path: Some(contexts_path.clone()),
        };
        assert_eq!(
            instances
                .machine_contexts
                .lock()
                .unwrap()
                .persisted
                .bindings
                .get("boat/box")
                .map(String::as_str),
            Some("acme")
        );

        // 2. Transient corruption observed -> `load_error` becomes `Some(...)`.
        std::fs::write(&contexts_path, "{transient corrupt").expect("corrupt");
        assert!(
            instances
                .context_store_presence(&local, "boat/box")
                .is_err()
        );
        assert!(
            instances
                .machine_contexts
                .lock()
                .unwrap()
                .load_error
                .is_some()
        );

        // 3. Repaired externally to `boat/box -> beta`.
        std::fs::write(&contexts_path, r#"{"boat/box":"beta"}"#).expect("repair beta");

        // 4. Next operation reloads `beta` cleanly and MUST NOT clobber `beta` with cached `acme`!
        let (has_bindings, _) = instances
            .context_store_presence(&local, "boat/box")
            .expect("reloaded beta");
        assert!(has_bindings);
        assert_eq!(
            instances
                .machine_contexts
                .lock()
                .unwrap()
                .persisted
                .bindings
                .get("boat/box")
                .map(String::as_str),
            Some("beta"),
            "in-memory persisted cache must reflect repaired beta, not stale acme"
        );
        let on_disk = std::fs::read_to_string(&contexts_path).expect("read on disk");
        assert!(
            on_disk.contains("beta") && !on_disk.contains("acme"),
            "repaired file on disk must keep beta and never be overwritten with stale acme: {on_disk}"
        );
    }
}
