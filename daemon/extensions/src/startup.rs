//! Hot-reload of stopped installed bundles on `kernel.module.start.v1`, and bounded
//! concurrency for background provider startup and restore so cold restarts with many
//! provider bundles do not storm `access.grant.v1` and trip `GRANT_WAIT`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::PoisonError;
use std::time::Duration;

use serde_json::{Value, json};
use sw_core::Daemon;
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::bundle;
use sw_kernel::{ContextId, EffectError, OperationId, Reason, reason};

use crate::ExtensionError;
use crate::host::{self, Process};
use crate::lifecycle_ext::scoped_start_key;
use crate::manifest::Manifest;
use crate::modules::{self, Behind, Modules, Offer, ProcessKey, Running};
use crate::modules_decl;

/// Merges global `[bundles.<id>].settings` with a Context override (shallow object merge;
/// Context keys win).
pub(crate) fn merge_settings(global: Option<&Value>, ctx: Option<&Value>) -> Option<Value> {
    match (global, ctx) {
        (None, None) => None,
        (Some(g), None) => Some(g.clone()),
        (None, Some(c)) => Some(c.clone()),
        (Some(Value::Object(g)), Some(Value::Object(c))) => {
            let mut merged = g.clone();
            for (k, v) in c {
                merged.insert(k.clone(), v.clone());
            }
            Some(Value::Object(merged))
        }
        (Some(_), Some(c)) => Some(c.clone()),
    }
}

/// Validates configured global and Context-scoped settings (including effective `{}` when
/// `manifest` declares `config_schema` and no `[bundles.<id>]` block is configured) against
/// its `config_schema`, failing closed with `SW_CONFIG_VALIDATION_FAILED`.
pub(crate) fn validate_configured_settings(
    manifest: &Manifest,
    global: &BTreeMap<String, Value>,
    per_context: &BTreeMap<ContextId, BTreeMap<String, Value>>,
) -> Result<(), ExtensionError> {
    let id = manifest.id();
    let global_val = global.get(id);
    let default_ctx = ContextId::default();
    let any_ctx_configured = per_context.values().any(|m| m.contains_key(id));
    if let Some(val) = global_val {
        let default_override = per_context.get(&default_ctx).and_then(|m| m.get(id));
        if let Some(merged) = merge_settings(Some(val), default_override) {
            manifest.validate_settings(&merged)?;
        }
    } else if !any_ctx_configured && manifest.config_schema().is_some() {
        manifest.validate_settings(&json!({}))?;
    }
    for (ctx, ctx_map) in per_context {
        if let Some(ctx_val) = ctx_map.get(id) {
            if let Some(merged) = merge_settings(global_val, Some(ctx_val)) {
                manifest.validate_settings(&merged)?;
            }
        } else if let Some(val) = global_val
            && *ctx != default_ctx
        {
            manifest.validate_settings(val)?;
        }
    }
    Ok(())
}

/// Maximum number of modules started concurrently during background boot/restore, and
/// maximum number of modules granting destinations at once.
pub(crate) const STARTUP_CONCURRENCY: usize = 2;

/// How long a background startup wave waits for one `kernel.module.start.v1` Operation
/// to settle before releasing its concurrency slot (just past the kernel's 2-minute
/// lifecycle capability timeout).
const START_SETTLE_WAIT: Duration = Duration::from_secs(130);

fn extension_error(err: ExtensionError) -> EffectError {
    match err {
        ExtensionError::Manifest { reason, message } => {
            modules::failed(Reason::new(reason), message)
        }
        ExtensionError::Installed { path, message } => modules::failed(
            Reason::new("SW_MODULE_START_FAILED"),
            format!("{path}: {message}"),
        ),
        ExtensionError::Duplicate(reference) => modules::failed(
            reason::SW_MODULE_STATE,
            format!("{reference} is offered twice"),
        ),
    }
}

/// Result of re-reading an installed bundle from disk before starting it.
struct Reloaded {
    digest: Digest<BundleKind>,
    offer: Offer,
    replaced: Option<Digest<BundleKind>>,
}

use crate::bundle_lock::bundle_root_of;

impl Modules {
    /// Starts a module for `kernel.module.start.v1`. When a stopped `Behind::Installed`
    /// bundle is started, re-reads its on-disk `install.json`, `manifest.json` and
    /// `schemas.json`, re-verifying all boot-time constraints before spawning and
    /// refreshing the offered Generation on success so `sw provider install` takes
    /// effect on stop -> start without restarting `forged`. When `unpinned` is true
    /// (`arguments.digest.is_none()`), resolves `.current` across sibling digest directories.
    pub(crate) async fn start_with_reload(
        &self,
        digest: Digest<BundleKind>,
        offer: Offer,
        start: OperationId,
        caller_context: &ContextId,
        caller_authority: Option<String>,
        unpinned: bool,
    ) -> Result<(Digest<BundleKind>, Offer, Option<Value>), EffectError> {
        let initial_key = ProcessKey::for_manifest(
            digest,
            &offer.manifest,
            caller_context,
            caller_authority.clone(),
        );
        if self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&initial_key)
        {
            let isolation = match &offer.code {
                Behind::Installed(installed) => Some(host::isolation(installed)),
                Behind::Compiled { .. } => None,
            };
            return Ok((initial_key.digest, offer, isolation));
        }
        let reloaded = self.reload_installed(digest, offer, unpinned)?;
        let next_key = ProcessKey::for_manifest(
            reloaded.digest,
            &reloaded.offer.manifest,
            caller_context,
            caller_authority,
        );
        let isolation = self
            .start(next_key, &reloaded.offer, start, reloaded.replaced)
            .await?;
        Ok((reloaded.digest, reloaded.offer, isolation))
    }

    /// Re-reads a stopped installed bundle's directory from disk when its on-disk files
    /// differ from the offered in-memory `Installed` record. When `unpinned` is true, resolves
    /// `.current` at the bundle root so sibling digest directory upgrades take effect.
    fn reload_installed(
        &self,
        digest: Digest<BundleKind>,
        offer: Offer,
        unpinned: bool,
    ) -> Result<Reloaded, EffectError> {
        let Behind::Installed(installed) = &offer.code else {
            return Ok(Reloaded {
                digest,
                offer,
                replaced: None,
            });
        };
        let target_dir = if unpinned {
            let root = bundle_root_of(&installed.dir);
            crate::installed::current_dir(root).unwrap_or_else(|| installed.dir.clone())
        } else {
            installed.dir.clone()
        };
        let fresh = crate::installed::read(&target_dir).map_err(extension_error)?;
        if fresh.manifest.id() != installed.manifest.id() {
            return Err(modules::failed(
                Reason::new("SW_MODULE_START_FAILED"),
                format!(
                    "{} on disk declares bundle {}, not {}; nothing ran",
                    target_dir.display(),
                    fresh.manifest.id(),
                    installed.manifest.id(),
                ),
            ));
        }
        if let Some(past) = fresh.past(&self.settings.ceilings) {
            return Err(extension_error(past));
        }
        let changed = fresh.generation != installed.generation
            || fresh.dir != installed.dir
            || fresh.executable != installed.executable
            || fresh.executable_sha256 != installed.executable_sha256
            || fresh.trust != installed.trust
            || fresh.signer != installed.signer
            || fresh.conformance != installed.conformance
            || fresh.limits != installed.limits
            || fresh.manifest.digest != installed.manifest.digest;
        if !changed {
            return Ok(Reloaded {
                digest,
                offer,
                replaced: None,
            });
        }
        fresh
            .manifest
            .register_claims(self.settings.claim_types.as_ref(), &fresh.generation)
            .map_err(extension_error)?;
        let next_digest = fresh.generation;
        let next_offer = Offer {
            manifest: fresh.manifest.clone(),
            code: Behind::Installed(fresh),
        };
        // Ensure capability declarations build cleanly before spawning anything.
        modules_decl::declarations(&self.me, next_digest, &next_offer).map_err(extension_error)?;
        Ok(Reloaded {
            digest: next_digest,
            offer: next_offer,
            replaced: Some(digest),
        })
    }

    /// Records a newly started subprocess in `running` and, when a stopped bundle hot-reloaded
    /// a newer on-disk install record, atomically refreshes `offered` under the `offered` ->
    /// `running` lock order. Returns `Ok(false)` if another concurrent start already installed a
    /// process under `key`, or `Err(SW_MODULE_STATE)` if a provider upgrade for this bundle
    /// began concurrently.
    pub(crate) fn commit_installed(
        &self,
        key: ProcessKey,
        offer: &Offer,
        process: Arc<Process>,
        replaced: Option<Digest<BundleKind>>,
    ) -> Result<bool, EffectError> {
        let bundle_id = offer.manifest.id();
        let ctx_for_record = key.context.clone().unwrap_or_default();
        if let Some(old_digest) = replaced {
            let mut offered = self.offered.write().unwrap_or_else(PoisonError::into_inner);
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            if self.is_upgrading_bundle(bundle_id) {
                return Err(modules::failed(
                    reason::SW_MODULE_STATE,
                    format!(
                        "cannot start provider bundle {bundle_id} while an upgrade is in flight"
                    ),
                ));
            }
            if running.contains_key(&key) {
                return Ok(false);
            }
            let old_still_running =
                old_digest != key.digest && running.keys().any(|k| k.digest == old_digest);
            let keep_old = old_still_running
                || (old_digest != key.digest
                    && offered.get(&old_digest).is_some_and(|old_offer| {
                        match (&old_offer.code, &offer.code) {
                            (Behind::Installed(old_inst), Behind::Installed(new_inst)) => {
                                old_inst.dir != new_inst.dir
                                    && old_inst.dir.join(crate::installed::MANIFEST).is_file()
                            }
                            _ => false,
                        }
                    }));
            offered.insert(key.digest, offer.clone());
            if old_digest != key.digest && !keep_old {
                offered.remove(&old_digest);
            }
            running.insert(key.clone(), Running::Process(process));
            drop(running);
            drop(offered);
            self.set_active_generation(bundle_id.to_owned(), key.digest);
            self.record_context_generation(bundle_id, &ctx_for_record, key.digest);
            if let Behind::Installed(inst) = &offer.code {
                let forbidden = sw_bundle::Forbidden {
                    socket: Some(self.settings.confine.socket.clone()),
                    state: Some(self.settings.confine.state.clone()),
                };
                self.roles.refresh_bundle(inst, &forbidden);
                self.settings.providers.refresh_bundle(inst, &forbidden);
            }
            tracing::info!(
                bundle = %bundle_id,
                from = %old_digest,
                to = %key.digest,
                version = %offer.manifest.manifest.version,
                "module.reloaded"
            );
            Ok(true)
        } else {
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            if self.is_upgrading_bundle(bundle_id) {
                return Err(modules::failed(
                    reason::SW_MODULE_STATE,
                    format!(
                        "cannot start provider bundle {bundle_id} while an upgrade is in flight"
                    ),
                ));
            }
            if running.contains_key(&key) {
                return Ok(false);
            }
            let digest = key.digest;
            running.insert(key, Running::Process(process));
            drop(running);
            self.record_context_generation(bundle_id, &ctx_for_record, digest);
            Ok(true)
        }
    }

    /// Returns the active (`.current`) Generation digest for `bundle`, or the sole offered
    /// Generation if only one exists.
    pub(crate) fn active_digest(&self, bundle: &str) -> Option<Digest<BundleKind>> {
        let offered = self.offered_read();
        if let Some(d) = self
            .active_generations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(bundle)
            .copied()
            && offered.get(&d).is_some_and(|o| o.manifest.id() == bundle)
        {
            return Some(d);
        }
        let mut matching = offered
            .iter()
            .filter(|(_, o)| o.manifest.id() == bundle)
            .map(|(d, _)| *d);
        let first = matching.next()?;
        if matching.next().is_none() {
            Some(first)
        } else {
            None
        }
    }

    /// Returns the explicit active (`.current`) Generation digest recorded for `bundle`, if any.
    pub(crate) fn active_generation_of(&self, bundle: &str) -> Option<Digest<BundleKind>> {
        self.active_generations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(bundle)
            .copied()
    }

    /// Returns the shared [`sw_bundle::RoleSession`] for `bundle` in `context` when `key` is
    /// an un-narrowed (`authority.is_none()`) process matching either `context`'s pinned
    /// generation or (when unpinned) the bundle-wide active generation.
    pub(crate) fn role_session_for(
        &self,
        bundle: &str,
        key: &ProcessKey,
        context: &ContextId,
    ) -> Option<sw_bundle::RoleSession> {
        let expected = self
            .context_generation(bundle, context)
            .or_else(|| self.active_generation_of(bundle));
        if key.authority.is_some() || expected.is_some_and(|d| d != key.digest) {
            return None;
        }
        self.roles.session_in(bundle, context)
    }

    /// Records bundle IDs whose boot `.current` pointer was invalid/dangling.
    pub(crate) fn set_invalid_current_bundles(&self, ids: BTreeSet<String>) {
        *self
            .invalid_current_bundles
            .write()
            .unwrap_or_else(PoisonError::into_inner) = ids;
    }

    /// Updates the active (`.current`) Generation digest for `bundle` and clears any stale
    /// invalid-pointer marker once a healthy `.current` is published.
    pub(crate) fn set_active_generation(&self, bundle: String, digest: Digest<BundleKind>) {
        self.invalid_current_bundles
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&bundle);
        self.active_generations
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(bundle, digest);
    }

    /// Returns the resolved `[bundles.<id>].settings` JSON for `bundle` in `context`.
    pub(crate) fn settings_for(&self, bundle: &str, context: &ContextId) -> Option<Value> {
        let global = self.bundle_settings.get(bundle);
        let ctx = self
            .context_bundle_settings
            .get(context)
            .and_then(|m| m.get(bundle));
        merge_settings(global, ctx)
    }

    /// Validates all configured settings for `manifest` (plus effective settings in `context`)
    /// against its `config_schema`.
    pub(crate) fn validate_settings_for_in(
        &self,
        manifest: &Manifest,
        context: &ContextId,
    ) -> Result<(), ExtensionError> {
        validate_configured_settings(
            manifest,
            &self.bundle_settings,
            &self.context_bundle_settings,
        )?;
        let resolved = self.settings_for(manifest.id(), context);
        if resolved.is_some() || manifest.config_schema().is_some() {
            let effective = resolved.unwrap_or_else(|| json!({}));
            manifest.validate_settings(&effective)?;
        }
        Ok(())
    }

    /// Closes a broker listener only if no live running process in this host still references
    /// `principal`.
    pub(crate) fn close_broker_if_unused(&self, principal: &str) {
        let still_used = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .any(|r| matches!(r, Running::Process(p) if p.principal.as_deref() == Some(principal)));
        if !still_used && let Some(brokering) = &self.settings.brokering {
            brokering.close(principal);
        }
    }

    /// Stops and forgets every Generation/Context process of `bundle` this host runs.
    pub(crate) async fn release(&self, bundle: &str) {
        let taken: Vec<Running> = {
            let offered = self.offered_read();
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            let keys: Vec<ProcessKey> = running
                .keys()
                .filter(|k| {
                    offered
                        .get(&k.digest)
                        .is_some_and(|o| o.manifest.id() == bundle)
                })
                .cloned()
                .collect();
            keys.iter().filter_map(|k| running.remove(k)).collect()
        };
        for running in taken {
            if let Running::Process(process) = running {
                process.stop(&self.settings.kill_group).await;
                if let Some(principal) = &process.principal {
                    self.close_broker_if_unused(principal);
                }
            }
        }
    }

    /// Starts every `(bundle, ContextId)` provider session with a configured instance, as the
    /// daemon's own start keyed by the bundle, Context, and epoch (decision 6), skipping any
    /// `(bundle, ContextId)` already scheduled by startup restore while still registering idle
    /// wake callbacks for every configured session.
    pub(crate) async fn start_configured_providers_excluding(
        &self,
        daemon: &Daemon,
        already_scheduled: &BTreeSet<(String, ContextId)>,
    ) {
        let epoch = daemon.info().epoch.get();
        let mut pending = Vec::new();
        for (id, ctx, session) in self.settings.providers.context_sessions() {
            if !session.configured() {
                continue;
            }
            if !self.offered_read().values().any(|o| o.manifest.id() == id) {
                continue;
            }
            self.register_idle_wake(&session, daemon, &id, epoch, &ctx);
            if already_scheduled.contains(&(id.clone(), ctx.clone())) {
                continue;
            }
            if let Some(rec) = self.repair.failed_inputs.get(&id, &ctx)
                && let Some(chosen_digest) = self
                    .context_generation(&id, &ctx)
                    .filter(|d| self.offered_read().contains_key(d))
                    .or_else(|| self.active_digest(&id))
                    .or_else(|| {
                        rec.generation
                            .as_deref()
                            .and_then(|d| d.parse::<Digest<BundleKind>>().ok())
                            .filter(|d| self.offered_read().contains_key(d))
                    })
                && let Some(offer) = self.offered_read().get(&chosen_digest).cloned()
                && !self.should_self_heal_failed(
                    &id,
                    &ctx,
                    rec.generation.as_deref().unwrap_or(""),
                    Some(rec.reason.as_str()),
                    &chosen_digest,
                    &offer,
                    true,
                )
            {
                continue;
            }
            let key = scoped_start_key("provider", &id, &ctx, epoch);
            pending.push((id, key, None, ctx));
        }
        self.spawn_bounded_starts(daemon.clone(), pending, "module.provider.start");
    }

    /// Appends restore start entries for `id`, preserving each Context's recorded Generation.
    pub(crate) fn push_restore_targets(
        &self,
        id: &str,
        digest: &str,
        offer: &Offer,
        epoch: u64,
        pending: &mut Vec<(String, String, Option<String>, ContextId)>,
    ) {
        let resolve_for = |ctx: &ContextId| -> String {
            self.context_generation(id, ctx)
                .filter(|d| self.offered_read().contains_key(d))
                .map_or_else(|| digest.to_owned(), |d| d.to_string())
        };
        if offer.manifest.provider().is_some() {
            let configured: Vec<ContextId> = self
                .settings
                .providers
                .context_sessions()
                .into_iter()
                .filter(|(bundle, _, session)| bundle == id && session.configured())
                .map(|(_, ctx, _)| ctx)
                .collect();
            if !configured.is_empty() {
                for ctx in configured {
                    let key = scoped_start_key("restore", id, &ctx, epoch);
                    pending.push((id.to_owned(), key, Some(resolve_for(&ctx)), ctx));
                }
                return;
            }
        }
        if offer.manifest.is_context_isolated() {
            let recorded = self.recorded_contexts_for(id);
            if !recorded.is_empty() {
                let offered = self.offered_read();
                for (ctx, gen_digest) in recorded {
                    let chosen = if offered.contains_key(&gen_digest) {
                        gen_digest.to_string()
                    } else {
                        digest.to_owned()
                    };
                    let key = scoped_start_key("restore", id, &ctx, epoch);
                    pending.push((id.to_owned(), key, Some(chosen), ctx));
                }
                return;
            }
        }
        let default_ctx = ContextId::default();
        let key = scoped_start_key("restore", id, &default_ctx, epoch);
        pending.push((
            id.to_owned(),
            key,
            Some(resolve_for(&default_ctx)),
            default_ctx,
        ));
    }

    /// Registers `session`'s single-owner idle wake callback.
    pub(crate) fn register_idle_wake(
        &self,
        session: &sw_bundle::Session,
        daemon: &Daemon,
        id: &str,
        _epoch: u64,
        context: &ContextId,
    ) {
        self.register_single_owner_provider_wake(session, daemon, id, context);
    }
}

type StartupItem = (String, String, Option<String>, ContextId);

/// Interleaves startup items round-robin across `ContextId`s so a burst of slow bundles in
/// one Context never starves another Context's startup permits (Performance Gate P1).
pub(crate) fn interleave_by_context(items: Vec<StartupItem>) -> Vec<StartupItem> {
    let mut by_ctx: BTreeMap<ContextId, std::collections::VecDeque<StartupItem>> = BTreeMap::new();
    for item in items {
        by_ctx.entry(item.3.clone()).or_default().push_back(item);
    }
    let mut ordered = Vec::new();
    while !by_ctx.is_empty() {
        let keys: Vec<ContextId> = by_ctx.keys().cloned().collect();
        for ctx in keys {
            if let Some(queue) = by_ctx.get_mut(&ctx) {
                if let Some(item) = queue.pop_front() {
                    ordered.push(item);
                }
                if queue.is_empty() {
                    by_ctx.remove(&ctx);
                }
            }
        }
    }
    ordered
}

impl Modules {
    /// Spawns a background task that submits and settles each module start in `items` with
    /// at most [`STARTUP_CONCURRENCY`] starts in flight across all boot/restore waves,
    /// interleaving round-robin across Contexts so one hot Context cannot starve another.
    pub(crate) fn spawn_bounded_starts(
        &self,
        daemon: Daemon,
        items: Vec<(String, String, Option<String>, ContextId)>,
        event: &'static str,
    ) {
        if items.is_empty() {
            return;
        }
        let ordered = interleave_by_context(items);
        let me = self.me.clone();
        let limit = self.startup_limit.clone();
        self.spawn_task(async move {
            let mut in_flight = tokio::task::JoinSet::new();
            for (id, key, digest, ctx) in ordered {
                if daemon.feed().is_closed() {
                    break;
                }
                let Ok(permit) = limit.clone().acquire_owned().await else {
                    break;
                };
                if daemon.feed().is_closed() {
                    break;
                }
                let daemon = daemon.clone();
                let me = me.clone();
                in_flight.spawn(async move {
                    let _permit = permit;
                    let resolved_digest = digest.or_else(|| {
                        me.upgrade()
                            .and_then(|modules| modules.active_digest(&id).map(|d| d.to_string()))
                    });
                    let arguments = match resolved_digest {
                        Some(digest) => json!({"bundle": id, "digest": digest}),
                        None => json!({"bundle": id}),
                    };
                    match modules::submit_settled_within_context(
                        &daemon,
                        &key,
                        bundle::START,
                        arguments,
                        START_SETTLE_WAIT,
                        ctx.clone(),
                    )
                    .await
                    {
                        Ok(state) if state == "succeeded" => {
                            tracing::info!(bundle = %id, context = %ctx, %key, "{event}");
                        }
                        Ok(state) => {
                            tracing::warn!(bundle = %id, context = %ctx, %key, %state, "{event} did not succeed");
                        }
                        Err(error) => {
                            tracing::warn!(bundle = %id, context = %ctx, %key, %error, "{event} was refused or did not settle");
                        }
                    }
                });
                while in_flight.try_join_next().is_some() {}
            }
            while in_flight.join_next().await.is_some() {}
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest_with_required_org() -> Manifest {
        let cfg_schema = json!({"type": "object"});
        let cfg_text = serde_json::to_string(&cfg_schema).expect("cfg");
        let cfg_digest = sw_digest::digest::<sw_digest::Schema>(&cfg_text)
            .expect("digest")
            .to_string();
        let mut schemas = BTreeMap::new();
        schemas.insert(cfg_digest.clone(), cfg_schema);
        let manifest_json = json!({
            "bundle": "scoped-pack",
            "version": "1.0.0",
            "publisher": "acme",
            "host": "subprocess",
            "host_protocol": {"min": 2, "max": 2},
            "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
            "configuration": cfg_digest,
            "config_schema": {
                "type": "object",
                "required": ["org_slug"],
                "properties": {"org_slug": {"type": "string", "minLength": 1}}
            },
            "secrets": [],
            "devices": [],
            "permissions": [],
            "network": [],
            "optional": [],
            "requires": [],
            "limits": {"in_flight": 1},
            "code_role": {
                "kind": "scoped-git",
                "verbs": ["resolve"],
                "class": "evidence_only"
            },
            "provides": []
        });
        Manifest::read(
            &serde_json::to_string(&manifest_json).expect("manifest json"),
            &schemas,
        )
        .expect("read manifest")
    }

    #[test]
    fn omitted_settings_fail_boot_while_single_context_settings_pass_boot_and_fail_default() {
        let manifest = manifest_with_required_org();
        let acme: ContextId = "acme".parse().expect("acme");
        let default_ctx = ContextId::default();

        // 1. Completely omitted settings (no global, no per-context) MUST fail closed at boot.
        let err = validate_configured_settings(&manifest, &BTreeMap::new(), &BTreeMap::new())
            .expect_err("completely omitted settings must fail at boot");
        assert!(
            err.to_string().contains("SW_CONFIG_VALIDATION_FAILED"),
            "unexpected error: {err}"
        );

        // 2. Single-Context settings (`[contexts.acme.bundles.scoped-pack]`, no global) MUST
        //    pass boot without failing on unconfigured `default`...
        let per_ctx = BTreeMap::from([(
            acme.clone(),
            BTreeMap::from([("scoped-pack".to_owned(), json!({"org_slug": "acme-inc"}))]),
        )]);
        validate_configured_settings(&manifest, &BTreeMap::new(), &per_ctx)
            .expect("single-context valid settings must pass boot");

        // ...and starting/validating specifically in unconfigured `default` fails closed on `{}`!
        let default_effective = merge_settings(
            None,
            per_ctx.get(&default_ctx).and_then(|m| m.get("scoped-pack")),
        )
        .unwrap_or_else(|| json!({}));
        let start_err = manifest
            .validate_settings(&default_effective)
            .expect_err("effective `{}` in unconfigured default Context must fail closed");
        assert!(
            start_err
                .to_string()
                .contains("SW_CONFIG_VALIDATION_FAILED"),
            "unexpected start error: {start_err}"
        );
    }

    #[test]
    fn interleave_by_context_prevents_hot_context_from_starving_sibling() {
        let a = ContextId::new("ctx-a").expect("ctx a");
        let b = ContextId::new("ctx-b").expect("ctx b");
        let items = vec![
            ("a1".into(), "k1".into(), None, a.clone()),
            ("a2".into(), "k2".into(), None, a.clone()),
            ("a3".into(), "k3".into(), None, a.clone()),
            ("b1".into(), "k4".into(), None, b.clone()),
        ];
        let ordered = interleave_by_context(items);
        let ids: Vec<&str> = ordered.iter().map(|(id, _, _, _)| id.as_str()).collect();
        // With STARTUP_CONCURRENCY = 2, `a1` and `b1` run in the first wave before `a2`/`a3`.
        assert_eq!(ids, vec!["a1", "b1", "a2", "a3"]);
    }
}
