//! Per-context module lifecycle helpers: context-scoped stop (`release_in_context`),
//! unconfigured provider start refusal, multi-context hot-upgrade guards, and durable
//! per-`(bundle_id, ContextId)` generation tracking for exact restore across restarts.

use std::collections::BTreeSet;
use std::sync::{Arc, PoisonError};

use sw_core::Daemon;
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::{ContextId, EffectError, OperationId, ViewRequest, bundle, reason};

use crate::installed::Installed;
use crate::manifest::Manifest;
use crate::modules::{self, Modules, ProcessKey, Running};
use crate::provider::Providers;

/// Whether `manifest` serves exclusively a compute provider role (no capabilities or other roles).
pub(crate) fn is_pure_provider(manifest: &Manifest) -> bool {
    manifest.provider().is_some()
        && manifest.manifest.provides.is_empty()
        && manifest.network_role().is_none()
        && manifest.ticket_role().is_none()
        && manifest.code_role().is_none()
        && manifest.registry_role().is_none()
        && manifest.ingress_role().is_none()
        && manifest.vpn_pack_role().is_none()
}

/// Checks provider configuration and live session compatibility for a provider start or upgrade
/// (usable even without `Modules`).
pub(crate) fn check_provider_start_config(
    providers: &Providers,
    installed: &Installed,
    context: &ContextId,
) -> Result<(), EffectError> {
    let id = installed.manifest.id();
    if is_pure_provider(&installed.manifest) && providers.has_bundle(id) {
        let configured = providers
            .session_in(id, context)
            .is_some_and(|s| s.configured());
        if !configured {
            return Err(modules::failed(
                sw_compute::reason::SW_PROVIDER_CONFIGURATION,
                format!(
                    "{} has no configured provider instance in context {:?}; refusing to start unattached provider process",
                    installed.manifest.reference(),
                    context.as_str(),
                ),
            ));
        }
    }
    if let Err(why) = providers.check_session_compat(installed, context) {
        return Err(modules::failed(reason::SW_MODULE_STATE, why));
    }
    Ok(())
}

/// Checks provider configuration and session compatibility when upgrading a bundle (usable even
/// without `Modules`).
pub(crate) fn check_provider_upgrade_compat(
    providers: &Providers,
    staged: &Installed,
    target_ctx: &ContextId,
) -> Result<(), EffectError> {
    check_provider_start_config(providers, staged, target_ctx)
}

/// RAII guard tracking an in-flight provider bundle upgrade on [`Modules::upgrading_bundles`].
/// While held, concurrent starts of `bundle` are refused with `SW_MODULE_STATE`.
pub(crate) struct UpgradeGuard {
    modules: Arc<Modules>,
    bundle: String,
}

impl Drop for UpgradeGuard {
    fn drop(&mut self) {
        self.modules
            .upgrading_bundles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.bundle);
    }
}

impl Modules {
    /// Whether any process of `bundle` (across any Generation or Context) is currently running.
    pub(crate) fn has_any_running_bundle(&self, bundle: &str) -> bool {
        let offered = self.offered_read();
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        running.keys().any(|k| {
            offered
                .get(&k.digest)
                .is_some_and(|o| o.manifest.id() == bundle)
        })
    }

    /// Stops `bundle` in `context` and returns the module's resulting state (`"ready"` when
    /// sibling contexts still have running processes, else `"stopped"`).
    pub(crate) async fn stop_in_context(&self, bundle: &str, context: &ContextId) -> &'static str {
        self.release_in_context(bundle, context).await;
        if self.has_any_running_bundle(bundle) {
            "ready"
        } else {
            "stopped"
        }
    }

    /// Stops and forgets `bundle`'s running processes in `context` (for context-isolated
    /// manifests), leaving sibling Contexts' processes untouched. For non-isolated manifests,
    /// stops the shared process.
    pub(crate) async fn release_in_context(&self, bundle: &str, context: &ContextId) {
        let taken: Vec<Running> = {
            let offered = self.offered_read();
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            let keys: Vec<ProcessKey> = running
                .keys()
                .filter(|k| {
                    offered.get(&k.digest).is_some_and(|o| {
                        o.manifest.id() == bundle
                            && (!o.manifest.is_context_isolated()
                                || k.context.as_ref() == Some(context))
                    })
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
        self.forget_context_generation(bundle, context);
    }

    /// Stops and forgets ONLY the single process started by `start` for `bundle` in `context`
    /// (or the shared process for non-isolated manifests), leaving sibling Context/authority
    /// processes untouched.
    pub(crate) async fn release_start_in_context(
        &self,
        bundle: &str,
        context: &ContextId,
        start: OperationId,
    ) {
        let taken: Vec<Running> = {
            let offered = self.offered_read();
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            let keys: Vec<ProcessKey> = running
                .iter()
                .filter_map(|(k, r)| match r {
                    Running::Process(p)
                        if p.start == start
                            && offered.get(&k.digest).is_some_and(|o| {
                                o.manifest.id() == bundle
                                    && (!o.manifest.is_context_isolated()
                                        || k.context.as_ref() == Some(context))
                            }) =>
                    {
                        Some(k.clone())
                    }
                    _ => None,
                })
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

    /// Starts again, as the daemon's own start keyed by the epoch, every module the log
    /// leaves ready or draining whose host holds something. Returns the set of
    /// `(bundle_id, ContextId)` pairs scheduled so `start_providers_excluding` skips duplicate
    /// unpinned starts.
    pub(crate) async fn restore(&self, daemon: &Daemon) -> BTreeSet<(String, ContextId)> {
        let page = daemon
            .view(ViewRequest {
                view: bundle::VIEW.into(),
                budget: sw_kernel::Budget {
                    rows: None,
                    bytes: None,
                },
                ..ViewRequest::default()
            })
            .await;
        let Ok(page) = page else {
            return BTreeSet::new();
        };
        let epoch = daemon.info().epoch.get();
        // Pass 1: record every `(bundle, context)` currently failed and suppressed so a healthy
        // sibling Context's restart row can NEVER re-submit an unchanged failed Context.
        let mut suppressed_failed: std::collections::BTreeSet<(String, ContextId)> =
            std::collections::BTreeSet::new();
        for row in &page.rows {
            if row["boot_failure"].as_bool() == Some(true)
                || row["state"].as_str() != Some("failed")
            {
                continue;
            }
            let (Some(id), Some(digest)) = (row["bundle"].as_str(), row["digest"].as_str()) else {
                continue;
            };
            let row_ctx = row["context"]
                .as_str()
                .and_then(|s| s.parse::<ContextId>().ok())
                .unwrap_or_default();
            let chosen = self
                .context_generation(id, &row_ctx)
                .filter(|d| self.offered_read().contains_key(d))
                .or_else(|| self.active_digest(id))
                .or_else(|| digest.parse::<Digest<BundleKind>>().ok());
            if let Some(chosen_digest) = chosen
                && let Some(offer) = self.offered_read().get(&chosen_digest).cloned()
                && !self.should_self_heal_failed(
                    id,
                    &row_ctx,
                    digest,
                    row["reason"].as_str(),
                    &chosen_digest,
                    &offer,
                    false,
                )
            {
                suppressed_failed.insert((id.to_owned(), row_ctx));
            }
        }

        let mut pending = Vec::new();
        let mut scheduled_keys: std::collections::BTreeSet<(String, ContextId)> =
            std::collections::BTreeSet::new();
        let mut push_dedup = |id: String, key: String, dig: Option<String>, ctx: ContextId| {
            if suppressed_failed.contains(&(id.clone(), ctx.clone())) {
                return;
            }
            if scheduled_keys.insert((id.clone(), ctx.clone())) {
                pending.push((id, key, dig, ctx));
            }
        };
        for row in &page.rows {
            if row["boot_failure"].as_bool() == Some(true) {
                continue;
            }
            let (Some(id), Some(digest), Some(state)) = (
                row["bundle"].as_str(),
                row["digest"].as_str(),
                row["state"].as_str(),
            ) else {
                continue;
            };
            let row_ctx = row["context"]
                .as_str()
                .and_then(|s| s.parse::<ContextId>().ok())
                .unwrap_or_default();
            if matches!(state, "starting" | "draining") {
                let offer = digest
                    .parse::<Digest<BundleKind>>()
                    .ok()
                    .and_then(|d| self.offered_read().get(&d).cloned());
                let Some(offer) = offer else {
                    tracing::warn!(bundle = %id, %digest, reason = %reason::SW_MODULE_UNKNOWN, "the module's Generation is not offered; its restore is skipped");
                    continue;
                };
                if !offer.holds() {
                    continue;
                }
                if !row_ctx.is_default() {
                    let chosen = self
                        .context_generation(id, &row_ctx)
                        .filter(|d| self.offered_read().contains_key(d))
                        .map_or_else(|| digest.to_owned(), |d| d.to_string());
                    let key = scoped_start_key("restore", id, &row_ctx, epoch);
                    push_dedup(id.to_owned(), key, Some(chosen), row_ctx);
                } else {
                    let mut expanded = Vec::new();
                    self.push_restore_targets(id, digest, &offer, epoch, &mut expanded);
                    for (b, k, d, c) in expanded {
                        push_dedup(b, k, d, c);
                    }
                }
            } else if state == "failed" {
                let chosen = self
                    .context_generation(id, &row_ctx)
                    .filter(|d| self.offered_read().contains_key(d))
                    .or_else(|| self.active_digest(id))
                    .or_else(|| digest.parse::<Digest<BundleKind>>().ok());
                let Some(chosen_digest) = chosen else {
                    continue;
                };
                let Some(offer) = self.offered_read().get(&chosen_digest).cloned() else {
                    continue;
                };
                if !offer.holds() {
                    continue;
                }
                if !self.should_self_heal_failed(
                    id,
                    &row_ctx,
                    digest,
                    row["reason"].as_str(),
                    &chosen_digest,
                    &offer,
                    true,
                ) {
                    continue;
                }
                let chosen_str = chosen_digest.to_string();
                if !row_ctx.is_default() {
                    let key = scoped_start_key("restore", id, &row_ctx, epoch);
                    push_dedup(id.to_owned(), key, Some(chosen_str), row_ctx);
                } else {
                    let mut expanded = Vec::new();
                    self.push_restore_targets(id, &chosen_str, &offer, epoch, &mut expanded);
                    for (b, k, d, c) in expanded {
                        push_dedup(b, k, d, c);
                    }
                }
            }
        }
        let scheduled: BTreeSet<(String, ContextId)> = pending
            .iter()
            .map(|(id, _, _, ctx)| (id.clone(), ctx.clone()))
            .collect();
        self.spawn_bounded_starts(daemon.clone(), pending, "module.restore");
        scheduled
    }

    /// Acquires the in-flight upgrade guard for `bundle`, refusing if another upgrade of
    /// `bundle` is already in progress.
    pub(crate) fn begin_provider_upgrade(
        self: &Arc<Self>,
        bundle: &str,
    ) -> Result<UpgradeGuard, EffectError> {
        let mut upgrading = self
            .upgrading_bundles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !upgrading.insert(bundle.to_owned()) {
            return Err(modules::failed(
                reason::SW_MODULE_STATE,
                format!("provider bundle {bundle} already has an upgrade in flight"),
            ));
        }
        Ok(UpgradeGuard {
            modules: Arc::clone(self),
            bundle: bundle.to_owned(),
        })
    }

    /// Whether a provider hot-upgrade for `bundle` is currently in flight.
    pub(crate) fn is_upgrading_bundle(&self, bundle: &str) -> bool {
        self.upgrading_bundles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(bundle)
    }

    /// Refuses starting a pure provider bundle in a Context that has no configured provider
    /// instance, refuses concurrent starts while a provider upgrade is in flight, and verifies
    /// compatibility with any existing live provider Session.
    pub(crate) fn guard_provider_start(
        &self,
        installed: &Installed,
        context: &ContextId,
    ) -> Result<(), EffectError> {
        let id = installed.manifest.id();
        if self.is_upgrading_bundle(id) {
            return Err(modules::failed(
                reason::SW_MODULE_STATE,
                format!("cannot start provider bundle {id} while an upgrade is in flight"),
            ));
        }
        check_provider_start_config(&self.settings.providers, installed, context)
    }

    /// Verifies that no sibling Context (`!= target_ctx`) has a running process for `bundle`.
    pub(crate) fn ensure_no_sibling_context_running(
        &self,
        bundle: &str,
        target_ctx: &ContextId,
    ) -> Result<(), EffectError> {
        let sibling_contexts: Vec<String> = {
            let offered = self.offered_read();
            let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            let mut set = BTreeSet::new();
            for k in running.keys() {
                if offered
                    .get(&k.digest)
                    .is_some_and(|o| o.manifest.id() == bundle)
                    && let Some(c) = &k.context
                    && c != target_ctx
                {
                    set.insert(c.as_str().to_owned());
                }
            }
            set.into_iter().collect()
        };
        if !sibling_contexts.is_empty() {
            return Err(modules::failed(
                reason::SW_MODULE_STATE,
                format!(
                    "cannot hot-upgrade provider bundle {bundle} from context {:?} while sibling contexts ({}) are actively serving; stop sibling contexts first",
                    target_ctx.as_str(),
                    sibling_contexts.join(", ")
                ),
            ));
        }
        Ok(())
    }

    /// Guards hot-upgrade of a provider bundle against unconfigured target Contexts, incompatible
    /// live Session changes (trust tier, kind, sockets, narrowing), and sibling Contexts still
    /// serving.
    pub(crate) fn guard_provider_upgrade(
        &self,
        bundle: &str,
        staged: &Installed,
        target_ctx: &ContextId,
    ) -> Result<(), EffectError> {
        check_provider_start_config(&self.settings.providers, staged, target_ctx)?;
        if staged.manifest.provider().is_none() && !self.settings.providers.has_bundle(bundle) {
            return Ok(());
        }
        self.ensure_no_sibling_context_running(bundle, target_ctx)
    }
}

/// Formats a daemon-owned start key for `(prefix, id, ctx, epoch)`, preserving
/// `<prefix>-<id>-<epoch>` for `ContextId::default()` and `<prefix>-<id>-<ctx>-<epoch>` for
/// non-default Contexts. When the formatted key would exceed 96 chars, hashes
/// `(prefix, id, ctx, epoch)` with SHA-256 into `<prefix>-<short>-<16-hex>-<epoch>`
/// (`<= 96` chars) so valid 63-char bundle + 63-char context names stay within `IntentKey`'s
/// 128-char limit.
pub(crate) fn scoped_start_key(prefix: &str, id: &str, ctx: &ContextId, epoch: u64) -> String {
    let candidate = if ctx.is_default() {
        format!("{prefix}-{id}-{epoch}")
    } else {
        format!("{prefix}-{id}-{ctx}-{epoch}")
    };
    if candidate.len() <= 96 {
        return candidate;
    }
    use sha2::Digest as _;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = sha2::Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(b"\0");
    hasher.update(id.as_bytes());
    hasher.update(b"\0");
    hasher.update(ctx.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(epoch.to_string().as_bytes());
    let sum = hasher.finalize();
    let hex: String = sum.iter().take(8).map(|b| format!("{b:02x}")).collect();
    let epoch_str = epoch.to_string();
    let fixed_len = prefix.len() + 1 + 1 + hex.len() + 1 + epoch_str.len();
    let max_short = 96usize.saturating_sub(fixed_len).min(id.len());
    let short = id[..max_short].trim_end_matches('-');
    if short.is_empty() {
        format!("{prefix}-{hex}-{epoch_str}")
    } else {
        format!("{prefix}-{short}-{hex}-{epoch_str}")
    }
}

#[cfg(test)]
#[path = "lifecycle_proptests.rs"]
mod lifecycle_proptests;

#[cfg(test)]
mod tests {
    use super::*;
    use sw_kernel::IntentKey;

    #[test]
    fn scoped_start_key_hashes_long_bundle_and_context_within_intent_key_limit() {
        let long_bundle = "a".repeat(63);
        let long_ctx: ContextId = "b".repeat(63).parse().expect("63-char context");
        let key = scoped_start_key("provider", &long_bundle, &long_ctx, 42);
        assert!(
            key.len() <= 96,
            "expected <= 96 chars, got {}: {key}",
            key.len()
        );
        IntentKey::new(key.clone()).expect("hashed key must be a valid IntentKey");

        let other_ctx: ContextId = "c".repeat(63).parse().expect("63-char context");
        let other_key = scoped_start_key("provider", &long_bundle, &other_ctx, 42);
        assert_ne!(key, other_key, "distinct contexts must hash distinctly");

        let short_ctx: ContextId = "work".parse().expect("work");
        assert_eq!(
            scoped_start_key("provider", "sw-kind-cloud", &short_ctx, 7),
            "provider-sw-kind-cloud-work-7"
        );
        assert_eq!(
            scoped_start_key("provider", "sw-kind-cloud", &ContextId::default(), 7),
            "provider-sw-kind-cloud-7"
        );

        // Any candidate exceeding 96 chars must hash into <= 96 chars.
        let medium_bundle = "m".repeat(50);
        let medium_ctx: ContextId = "c".repeat(40).parse().expect("40-char context");
        let medium_key = scoped_start_key("provider", &medium_bundle, &medium_ctx, 9);
        assert!(
            medium_key.len() <= 96,
            "expected <= 96 chars for 101-char candidate, got {}: {medium_key}",
            medium_key.len()
        );
        IntentKey::new(medium_key).expect("hashed medium key must be a valid IntentKey");
    }
}
