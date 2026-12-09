//! Provider bundles (provider-kinds-k2.md, decisions 5 and 6): an installed bundle with the
//! provider role serves instances of its kind through per-`(bundle_id, ContextId)` sessions, so
//! two isolated Contexts never share one provider process or bleed credentials across Contexts.
//! The composition root reads the installed bundles with [`providers`] before it configures any
//! instance, binds each configured `InstanceId` to its owning Context, registers each bundle's
//! routing factory beside the compiled-in kinds', and hands the sessions to the module host,
//! whose start of the bundle in a Context fills that Context's session and whose end of it
//! empties it. The daemon starts each `(bundle_id, ContextId)` pair with a configured instance
//! as its own `kernel.module.start.v1` in that Context.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};

use sw_bundle::role::Provider;
use sw_bundle::{Forbidden, Session};
use sw_compute::{
    Economics, Factory, InstanceId, ProviderEconomics, ProviderError, ProviderRefusal, reason,
};
use sw_kernel::{ContextId, EffectFuture, Reason};

use crate::installed::{self, Installed, Trust};

/// Predicate determining whether a provider `instance_id` is accessible to the active
/// `providers.observe.v1` caller.
pub type ObserveFilter = Arc<dyn Fn(&str) -> bool + Send + Sync>;

tokio::task_local! {
    /// Active per-instance allow predicate while executing `providers.observe.v1`.
    static OBSERVE_FILTER: ObserveFilter;
}

/// Runs `fut` with a per-instance filter for `providers.observe.v1` so isolated provider
/// bundle sessions outside the caller's Context boundary are skipped with zero RPC calls.
pub async fn scope_provider_observe<F, T>(filter: ObserveFilter, fut: F) -> T
where
    F: Future<Output = T>,
{
    OBSERVE_FILTER.scope(filter, fut).await
}

/// Wraps `instance.economics` (if present) so live `economics.observe` RPCs are skipped with
/// zero cross-context calls whenever `scope_provider_observe` disallows `instance.id`.
pub fn wrap_context_filtered_economics(instance: &mut sw_compute::Instance) {
    if let Some(econ) = instance.economics.take() {
        instance.economics = Some(Arc::new(ContextFilteredEconomics {
            inner: econ,
            instance_id: instance.id.clone(),
        }));
    }
}

struct ContextFilteredEconomics {
    inner: Arc<dyn Economics>,
    instance_id: InstanceId,
}

impl Economics for ContextFilteredEconomics {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let allowed = OBSERVE_FILTER
            .try_with(|allow| allow(self.instance_id.as_str()))
            .unwrap_or(true);
        if !allowed {
            return Box::pin(async {
                Err(ProviderError::from(ProviderRefusal::new(
                    Reason::new("SW_CONTEXT_BOUNDARY_VIOLATION"),
                    format!(
                        "provider instance {} is outside the caller's context boundary",
                        self.instance_id
                    ),
                )))
            });
        }
        self.inner.observe()
    }
}

#[derive(Debug, Clone)]
struct ProviderTemplate {
    provider: Provider,
    trust: Trust,
    forbidden: Forbidden,
}

impl ProviderTemplate {
    fn make_session(&self) -> Session {
        // An untrusted bundle's every answer passes the text rule (K4).
        match self.trust {
            Trust::Trusted => Session::new(self.provider.clone(), self.forbidden.clone()),
            Trust::Untrusted => Session::third_party(self.provider.clone(), self.forbidden.clone()),
        }
    }
}

#[derive(Debug, Default)]
struct ProviderState {
    templates: BTreeMap<String, ProviderTemplate>,
    sessions: BTreeMap<(String, ContextId), Session>,
}

/// The provider bundles this daemon serves, keyed by `(bundle_id, ContextId)`.
#[derive(Debug, Clone, Default)]
pub struct Providers {
    /// Pre-populated default-context sessions so single-context callers (`session` / `sessions`)
    /// stay zero-copy and backwards-compatible.
    defaults: BTreeMap<String, Session>,
    state: Arc<RwLock<ProviderState>>,
    instance_contexts: Arc<RwLock<BTreeMap<InstanceId, ContextId>>>,
}

impl Providers {
    /// Binds `instance_id` to `context` so provider bundle factories route its configuration and
    /// calls onto `(bundle_id, context)`'s isolated [`Session`].
    pub fn bind_instance_context(&self, instance_id: InstanceId, context: ContextId) {
        self.instance_contexts
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(instance_id, context);
    }

    /// Returns the [`ContextId`] bound to `instance_id`, or `ContextId::default()` when unbound.
    pub fn instance_context(&self, instance_id: &InstanceId) -> ContextId {
        self.instance_contexts
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(instance_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Each bundle's routing factory: looks up the Context bound for `config.id` (defaulting to
    /// `ContextId::default()`), obtains or creates the [`Session`] for `(bundle_id, ctx)`, and
    /// registers the instance onto that Context's session.
    pub fn factories(&self) -> Vec<Factory> {
        self.defaults
            .iter()
            .map(|(bundle_id, default_session)| {
                let mut factory = default_session.factory();
                let providers = self.clone();
                let bundle = bundle_id.clone();
                factory.build = Arc::new(move |fac, cfg, deps| {
                    let ctx = providers.instance_context(&cfg.id);
                    let session = providers.ensure_session_in(&bundle, &ctx).ok_or_else(|| {
                        ProviderError::from(ProviderRefusal::new(
                            reason::SW_PROVIDER_CONFIGURATION,
                            format!("provider bundle {bundle} is not installed"),
                        ))
                    })?;
                    let inner = session.factory();
                    let mut instance = (inner.build)(fac, cfg, deps)?;
                    wrap_context_filtered_economics(&mut instance);
                    Ok(instance)
                });
                factory
            })
            .collect()
    }

    /// The default-Context session of the bundle `bundle`.
    pub fn session(&self, bundle: &str) -> Option<&Session> {
        self.defaults.get(bundle)
    }

    /// Every bundle's default-Context session.
    pub fn sessions(&self) -> impl Iterator<Item = &Session> {
        self.defaults.values()
    }

    /// Returns the existing [`Session`] for `(bundle, context)`, if one has been created.
    pub fn session_in(&self, bundle: &str, context: &ContextId) -> Option<Session> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .sessions
            .get(&(bundle.to_owned(), context.clone()))
            .cloned()
    }

    /// Returns the [`Session`] for `(bundle, context)`, creating one from the installed provider
    /// template on demand if `bundle` is an installed provider bundle.
    pub fn ensure_session_in(&self, bundle: &str, context: &ContextId) -> Option<Session> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let key = (bundle.to_owned(), context.clone());
        if let Some(existing) = guard.sessions.get(&key) {
            return Some(existing.clone());
        }
        let tpl = guard.templates.get(bundle)?;
        let session = tpl.make_session();
        guard.sessions.insert(key, session.clone());
        Some(session)
    }

    /// Snapshot of every `(bundle_id, ContextId, Session)` currently registered across Contexts.
    pub fn context_sessions(&self) -> Vec<(String, ContextId, Session)> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .sessions
            .iter()
            .map(|((bundle, ctx), session)| (bundle.clone(), ctx.clone(), session.clone()))
            .collect()
    }

    /// Refreshes the stored provider template for `installed` (e.g. after hot-reload or
    /// hot-upgrade), preserving existing per-Context [`Session`]s so configured instances keep
    /// their shared link handles across hot-swaps.
    pub fn refresh_bundle(&self, installed: &Installed, forbidden: &Forbidden) {
        let id = installed.manifest.id().to_owned();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let Some(mut provider) = installed.manifest.provider() else {
            guard.templates.remove(&id);
            return;
        };
        let (class, why) = if installed.trust == crate::installed::Trust::Trusted {
            crate::class::class_of(&installed.dir, &installed.generation.to_string())
        } else {
            (
                sw_kernel::ProviderClass::EvidenceOnly,
                "untrusted host tier caps provider class to evidence_only".to_owned(),
            )
        };
        tracing::info!(bundle = %id, class = class.name(), %why, "provider.class");
        provider.class = class;
        guard.templates.insert(
            id,
            ProviderTemplate {
                provider,
                trust: installed.trust,
                forbidden: forbidden.clone(),
            },
        );
    }

    /// Whether `bundle` is registered as an installed provider bundle.
    pub fn has_bundle(&self, bundle: &str) -> bool {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .templates
            .contains_key(bundle)
    }

    /// Verifies that `installed` is compatible with any existing live [`Session`] for
    /// `(installed.manifest.id(), context)` so trust tier, provider kind, socket rules, or
    /// constraint narrowing cannot change silently on hot-reload or hot-upgrade.
    pub fn check_session_compat(
        &self,
        installed: &Installed,
        context: &ContextId,
    ) -> Result<(), String> {
        let id = installed.manifest.id();
        let Some(session) = self.session_in(id, context) else {
            return Ok(());
        };
        let Some(next_provider) = installed.manifest.provider() else {
            return Err(format!(
                "bundle {id} dropped its provider role while a live provider session exists; restart swd"
            ));
        };
        let next_third_party = installed.trust == Trust::Untrusted;
        if next_third_party != session.is_third_party() {
            return Err(format!(
                "provider bundle {id} changed trust tier across generations; restart swd to apply trust change"
            ));
        }
        let cur = session.provider();
        if next_provider.kind != cur.kind {
            return Err(format!(
                "provider bundle {id} changed kind from {} to {}; restart swd",
                cur.kind, next_provider.kind
            ));
        }
        if next_provider.sockets != cur.sockets {
            return Err(format!(
                "provider bundle {id} changed declared socket rules; restart swd to update confinement"
            ));
        }
        if next_provider.narrowing != cur.narrowing {
            return Err(format!(
                "provider bundle {id} changed constraint narrowing; restart swd"
            ));
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.defaults.is_empty()
    }
}

/// The provider bundles installed under `dir`. A directory that does not load is reported
/// when the extensions register, as any bad bundle is.
pub(crate) fn providers(
    dir: &Path,
    forbidden: Forbidden,
    ceilings: &crate::scope::Ceilings,
) -> Providers {
    providers_from_roots(&[dir], forbidden, ceilings)
}

/// The provider bundles installed across `roots` in precedence order, preferring each bundle's
/// active `.current` generation.
pub(crate) fn providers_from_roots(
    roots: &[&Path],
    forbidden: Forbidden,
    ceilings: &crate::scope::Ceilings,
) -> Providers {
    let loaded = installed::load_from_roots(roots, ceilings);
    providers_from_loaded(&loaded, forbidden)
}

/// Builds [`Providers`] from an already-scanned [`installed::LoadedBundles`] snapshot so boot
/// scans bundle roots once (`P5`).
pub(crate) fn providers_from_loaded(
    loaded: &installed::LoadedBundles,
    forbidden: Forbidden,
) -> Providers {
    let mut selected: BTreeMap<String, installed::Installed> = BTreeMap::new();
    for inst in &loaded.installed {
        let id = inst.manifest.id().to_owned();
        let is_cur = loaded.current.get(&id) == Some(&inst.generation);
        if is_cur || !selected.contains_key(&id) {
            selected.insert(id, inst.clone());
        }
    }
    let mut defaults = BTreeMap::new();
    let mut state = ProviderState::default();
    for installed in selected.into_values() {
        let Some(mut provider) = installed.manifest.provider() else {
            continue;
        };
        let id = installed.manifest.id().to_owned();
        // A person's raise holds for the build it names only (K4): any other build of the
        // bundle is evidence only.
        let (class, why) = if installed.trust == crate::installed::Trust::Trusted {
            crate::class::class_of(&installed.dir, &installed.generation.to_string())
        } else {
            (
                sw_kernel::ProviderClass::EvidenceOnly,
                "untrusted host tier caps provider class to evidence_only".to_owned(),
            )
        };
        tracing::info!(bundle = %id, class = class.name(), %why, "provider.class");
        provider.class = class;
        let template = ProviderTemplate {
            provider,
            trust: installed.trust,
            forbidden: forbidden.clone(),
        };
        let default_session = template.make_session();
        defaults.insert(id.clone(), default_session.clone());
        state.templates.insert(id.clone(), template);
        state
            .sessions
            .insert((id, ContextId::default()), default_session);
    }
    Providers {
        defaults,
        state: Arc::new(RwLock::new(state)),
        instance_contexts: Arc::new(RwLock::new(BTreeMap::new())),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use sw_compute::{
        Deps, InstanceConfig, InstanceId, InstanceRegistry, ProviderKind, SystemClock,
    };

    use super::*;
    use crate::manifest::Manifest;

    fn test_provider(bundle: &str, kind: &str) -> Provider {
        let cfg_schema = json!({"type": "object"});
        let cfg_digest = sw_digest::digest::<sw_digest::Schema>(&cfg_schema.to_string())
            .expect("digest")
            .to_string();
        let manifest_json = json!({
            "bundle": bundle,
            "version": "1.0.0",
            "publisher": "somewhere",
            "host": "subprocess",
            "host_protocol": {"min": 2, "max": 2},
            "platforms": ["any"],
            "configuration": cfg_digest,
            "secrets": [],
            "devices": [],
            "permissions": [],
            "network": [],
            "optional": [],
            "requires": [],
            "limits": {"in_flight": 1},
            "provider": {
                "kind": kind,
                "configuration": cfg_digest,
                "verbs": ["inventory"],
                "constraints": {
                    "architectures": ["amd64"],
                    "isolation": "container",
                    "persistence": "persistent",
                    "allocation": "allocate"
                },
                "class": "evidence_only",
                "ready": [],
                "sockets": [],
                "narrowing": {},
                "sealed": {"pointers": [], "pattern": "."}
            },
            "provides": []
        });
        let schemas = BTreeMap::from([(cfg_digest, cfg_schema)]);
        let manifest = Manifest::read(&manifest_json.to_string(), &schemas).expect("manifest");
        assert!(
            manifest.is_context_isolated(),
            "provider bundles must be context-isolated"
        );
        manifest.provider().expect("provider role")
    }

    #[test]
    fn routing_factory_isolates_instances_by_bound_context() {
        let bundle = "sw-kind-cloud";
        let template = ProviderTemplate {
            provider: test_provider(bundle, "cloud"),
            trust: Trust::Trusted,
            forbidden: Forbidden::default(),
        };
        let default_session = template.make_session();
        let mut state = ProviderState::default();
        state.templates.insert(bundle.to_owned(), template);
        state.sessions.insert(
            (bundle.to_owned(), ContextId::default()),
            default_session.clone(),
        );
        let providers = Providers {
            defaults: BTreeMap::from([(bundle.to_owned(), default_session)]),
            state: Arc::new(RwLock::new(state)),
            instance_contexts: Arc::new(RwLock::new(BTreeMap::new())),
        };

        let personal: ContextId = "personal".parse().expect("personal");
        let work: ContextId = "work".parse().expect("work");
        let id_personal = InstanceId::new("cloud-personal").expect("id");
        let id_work = InstanceId::new("cloud-work").expect("id");
        providers.bind_instance_context(id_personal.clone(), personal.clone());
        providers.bind_instance_context(id_work.clone(), work.clone());
        assert_eq!(providers.instance_context(&id_personal), personal);
        assert_eq!(providers.instance_context(&id_work), work);
        assert_eq!(
            providers.instance_context(&InstanceId::new("cloud-default").expect("id")),
            ContextId::default()
        );

        let mut registry = InstanceRegistry::new();
        for fac in providers.factories() {
            registry.register(fac).expect("register routing factory");
        }
        let deps = Deps::clock(Arc::new(SystemClock));
        for id in [id_personal, id_work] {
            registry
                .configure(
                    &InstanceConfig {
                        id,
                        kind: ProviderKind::new("cloud").expect("kind"),
                        configuration: json!({}),
                    },
                    &deps,
                )
                .expect("configure");
        }

        assert!(
            !providers
                .session(bundle)
                .expect("default session")
                .configured(),
            "default session must remain unconfigured when all instances belong to named contexts"
        );
        assert!(
            providers
                .session_in(bundle, &personal)
                .expect("personal session")
                .configured()
        );
        assert!(
            providers
                .session_in(bundle, &work)
                .expect("work session")
                .configured()
        );
        assert_eq!(providers.context_sessions().len(), 3);
    }
}
