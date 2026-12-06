//! Per-context module lifecycle helpers: context-scoped stop (`release_in_context`),
//! unconfigured provider start refusal, multi-context hot-upgrade guards, and durable
//! per-`(bundle_id, ContextId)` generation tracking for exact restore across restarts.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::PoisonError;

use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::{ContextId, EffectError, reason};

use crate::installed::Installed;
use crate::manifest::Manifest;
use crate::modules::{self, Modules, ProcessKey, Running};
use crate::provider::Providers;

/// Directory name inside `settings.work` (when `work` is not `<state>/extensions`) or file
/// suffix beside `settings.work` persisting the last started Generation digest per
/// `(bundle_id, ContextId)` so restart restores each Context's exact Generation.
pub(crate) const CONTEXT_GENERATIONS_FILE: &str = ".context-generations";

fn context_generations_path(work_dir: &Path) -> std::path::PathBuf {
    if work_dir.file_name().and_then(|n| n.to_str()) == Some("extensions") {
        work_dir.with_file_name("extensions-context-generations.json")
    } else {
        work_dir.join(CONTEXT_GENERATIONS_FILE).join("state.json")
    }
}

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

/// Loads persisted per-`(bundle_id, ContextId)` Generations from the extensions state sidecar.
pub(crate) fn load_context_generations(
    work_dir: &Path,
) -> BTreeMap<(String, ContextId), Digest<BundleKind>> {
    let path = context_generations_path(work_dir);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    let Ok(raw) = serde_json::from_str::<BTreeMap<String, BTreeMap<String, String>>>(&text) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (bundle, by_ctx) in raw {
        for (ctx_str, digest_str) in by_ctx {
            if let (Ok(ctx), Ok(digest)) = (
                ctx_str.parse::<ContextId>(),
                digest_str.parse::<Digest<BundleKind>>(),
            ) {
                out.insert((bundle.clone(), ctx), digest);
            }
        }
    }
    out
}

fn persist_context_generations(
    work_dir: &Path,
    map: &BTreeMap<(String, ContextId), Digest<BundleKind>>,
) {
    let mut nested: BTreeMap<&str, BTreeMap<&str, String>> = BTreeMap::new();
    for ((bundle, ctx), digest) in map {
        nested
            .entry(bundle.as_str())
            .or_default()
            .insert(ctx.as_str(), digest.to_string());
    }
    let Ok(bytes) = serde_json::to_vec(&nested) else {
        return;
    };
    let path = context_generations_path(work_dir);
    if let Some(parent) = path.parent()
        && std::fs::create_dir_all(parent).is_err()
    {
        return;
    }
    if let Err(err) = crate::upgrade_stage::write_atomic(&path, &bytes) {
        tracing::debug!(path = %path.display(), %err, "context_generations.persist_skipped");
    }
}

/// Checks provider session compatibility when upgrading a bundle (usable even without `Modules`).
pub(crate) fn check_provider_upgrade_compat(
    providers: &Providers,
    staged: &Installed,
    target_ctx: &ContextId,
) -> Result<(), EffectError> {
    if let Err(why) = providers.check_session_compat(staged, target_ctx) {
        return Err(modules::failed(reason::SW_MODULE_STATE, why));
    }
    Ok(())
}

impl Modules {
    /// Records the last started Generation digest for `(bundle, context)` and persists it.
    pub(crate) fn record_context_generation(
        &self,
        bundle: &str,
        context: &ContextId,
        digest: Digest<BundleKind>,
    ) {
        let snapshot = {
            let mut map = self
                .context_generations
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            map.insert((bundle.to_owned(), context.clone()), digest);
            map.clone()
        };
        persist_context_generations(&self.settings.work, &snapshot);
    }

    /// Removes the recorded Generation for `(bundle, context)` after an explicit context stop.
    pub(crate) fn forget_context_generation(&self, bundle: &str, context: &ContextId) {
        let snapshot = {
            let mut map = self
                .context_generations
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if map.remove(&(bundle.to_owned(), context.clone())).is_none() {
                return;
            }
            map.clone()
        };
        persist_context_generations(&self.settings.work, &snapshot);
    }

    /// Removes all recorded per-Context Generations for `bundle` on uninstall.
    pub(crate) fn forget_bundle_generations(&self, bundle: &str) {
        let snapshot = {
            let mut map = self
                .context_generations
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let before = map.len();
            map.retain(|(b, _), _| b != bundle);
            if map.len() == before {
                return;
            }
            map.clone()
        };
        persist_context_generations(&self.settings.work, &snapshot);
    }

    /// Returns the last started Generation digest for `(bundle, context)`, if recorded.
    pub(crate) fn context_generation(
        &self,
        bundle: &str,
        context: &ContextId,
    ) -> Option<Digest<BundleKind>> {
        self.context_generations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(bundle.to_owned(), context.clone()))
            .copied()
    }

    /// Returns every `(ContextId, Digest)` recorded for `bundle`.
    pub(crate) fn recorded_contexts_for(
        &self,
        bundle: &str,
    ) -> Vec<(ContextId, Digest<BundleKind>)> {
        self.context_generations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|((b, _), _)| b == bundle)
            .map(|((_, ctx), digest)| (ctx.clone(), *digest))
            .collect()
    }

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

    /// Refuses starting a pure provider bundle in a Context that has no configured provider
    /// instance, and verifies compatibility with any existing live provider Session.
    pub(crate) fn guard_provider_start(
        &self,
        installed: &Installed,
        context: &ContextId,
    ) -> Result<(), EffectError> {
        let id = installed.manifest.id();
        if is_pure_provider(&installed.manifest) && self.settings.providers.has_bundle(id) {
            let configured = self
                .settings
                .providers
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
        if let Err(why) = self
            .settings
            .providers
            .check_session_compat(installed, context)
        {
            return Err(modules::failed(reason::SW_MODULE_STATE, why));
        }
        Ok(())
    }

    /// Guards hot-upgrade of a provider bundle against incompatible live Session changes
    /// (trust tier, kind, sockets, narrowing) and against sibling Contexts still serving.
    pub(crate) fn guard_provider_upgrade(
        &self,
        bundle: &str,
        staged: &Installed,
        target_ctx: &ContextId,
    ) -> Result<(), EffectError> {
        check_provider_upgrade_compat(&self.settings.providers, staged, target_ctx)?;
        if staged.manifest.provider().is_none() && !self.settings.providers.has_bundle(bundle) {
            return Ok(());
        }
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
}

/// Formats a daemon-owned start key for `(prefix, id, ctx, epoch)`, preserving
/// `<prefix>-<id>-<epoch>` for `ContextId::default()` and `<prefix>-<id>-<ctx>-<epoch>` for
/// non-default Contexts. When the formatted key would exceed 120 chars, hashes
/// `(prefix, id, ctx, epoch)` with SHA-256 into `<prefix>-<short>-<16-hex>-<epoch>`
/// (`<= 96` chars) so valid 63-char bundle + 63-char context names stay within `IntentKey`'s
/// 128-char limit.
pub(crate) fn scoped_start_key(prefix: &str, id: &str, ctx: &ContextId, epoch: u64) -> String {
    let candidate = if ctx.is_default() {
        format!("{prefix}-{id}-{epoch}")
    } else {
        format!("{prefix}-{id}-{ctx}-{epoch}")
    };
    if candidate.len() <= 120 {
        return candidate;
    }
    use sha2::Digest as _;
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
    }
}
