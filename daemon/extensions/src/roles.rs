//! Daemon-side role sessions for installed bundles declaring `ticket_role`, `code_role`, or
//! `registry_role`.
//!
//! Mirrors [`crate::provider::Providers`]: each bundle declaring at least one pack role gets a
//! Context-scoped [`RoleSession`] wrapped by [`RemoteTicketSource`], [`RemoteCodeHost`], and/or
//! [`RemoteArtifactRegistry`]. Context-isolated bundles keep independent sessions per
//! `(bundle_id, ContextId)` so starting a pack in `beta` never overwrites `alpha`'s live link;
//! shared stateless bundles share the default Context session.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use sw_bundle::code_role::{CodeRole, DynCodeHost};
use sw_bundle::ingress_role::{DynIngressProvider, IngressRole};
use sw_bundle::registry_role::{DynArtifactRegistry, RegistryRole};
use sw_bundle::ticket_role::{DynTicketSource, TicketRole};
use sw_bundle::vpn_pack_role::VpnPackRole;
use sw_bundle::{
    Forbidden, RemoteArtifactRegistry, RemoteCodeHost, RemoteIngressProvider, RemoteTicketSource,
    RoleSession, RoleSessionOptions,
};
use sw_compute::UnixHttp;
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::ContextId;

use crate::installed::{Installed, Trust};

#[derive(Clone)]
struct BundleRoleTemplate {
    ticket: Option<TicketRole>,
    code: Option<CodeRole>,
    registry: Option<RegistryRole>,
    ingress: Option<IngressRole>,
    trust: Trust,
    forbidden: Forbidden,
    context_isolated: bool,
}

#[derive(Default)]
struct RoleState {
    http: Option<Arc<dyn UnixHttp>>,
    templates: BTreeMap<String, BundleRoleTemplate>,
    sessions: BTreeMap<(String, ContextId), RoleSession>,
    tickets: BTreeMap<(String, ContextId), Arc<dyn DynTicketSource>>,
    code: BTreeMap<(String, ContextId), Arc<dyn DynCodeHost>>,
    registries: BTreeMap<(String, ContextId), Arc<dyn DynArtifactRegistry>>,
    ingress: BTreeMap<(String, ContextId), Arc<dyn DynIngressProvider>>,
    vpn_packs: BTreeMap<String, VpnPackRole>,
}

impl std::fmt::Debug for RoleState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoleState")
            .field("bundles", &self.templates.keys().collect::<Vec<_>>())
            .field("sessions", &self.sessions.keys().collect::<Vec<_>>())
            .field("tickets", &self.tickets.keys().collect::<Vec<_>>())
            .field("code", &self.code.keys().collect::<Vec<_>>())
            .field("registries", &self.registries.keys().collect::<Vec<_>>())
            .field("ingress", &self.ingress.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Registry of active Protocol 2 role sessions and typed adapters (`DynTicketSource`,
/// `DynCodeHost`, `DynArtifactRegistry`) across installed bundles, isolated by `ContextId`
/// for Context-isolated bundles.
#[derive(Debug, Clone, Default)]
pub struct Roles {
    state: Arc<RwLock<RoleState>>,
}

impl Roles {
    /// Builds role sessions and adapters for every active installed bundle that declares
    /// `ticket_role`, `code_role`, or `registry_role`.
    pub fn from_installed(
        installed: &[Installed],
        current: &BTreeMap<String, Digest<BundleKind>>,
        forbidden: Forbidden,
    ) -> Self {
        Self::from_installed_with_http(installed, current, forbidden, None)
    }

    /// Builds role sessions and adapters with an optional host [`UnixHttp`] client for
    /// `deps.http` broker socket forwarding on stock `forged`.
    pub fn from_installed_with_http(
        installed: &[Installed],
        current: &BTreeMap<String, Digest<BundleKind>>,
        forbidden: Forbidden,
        http: Option<Arc<dyn UnixHttp>>,
    ) -> Self {
        let mut state = RoleState {
            http,
            ..RoleState::default()
        };
        let mut by_bundle: BTreeMap<&str, &Installed> = BTreeMap::new();
        for inst in installed {
            let id = inst.manifest.id();
            let is_cur = current.get(id) == Some(&inst.generation);
            if is_cur || !by_bundle.contains_key(id) {
                by_bundle.insert(id, inst);
            }
        }
        for inst in by_bundle.into_values() {
            register_entry(&mut state, inst, &forbidden);
        }
        Self {
            state: Arc::new(RwLock::new(state)),
        }
    }

    /// Registers or refreshes role adapters for `installed` (e.g. after hot-upgrade),
    /// preserving any existing per-Context [`RoleSession`]s for the bundle ID.
    pub fn refresh_bundle(&self, installed: &Installed, forbidden: &Forbidden) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        register_entry(&mut guard, installed, forbidden);
    }

    /// Returns the default-Context [`RoleSession`] for `bundle`, if it declares any pack role.
    pub fn session(&self, bundle: &str) -> Option<RoleSession> {
        self.session_in(bundle, &ContextId::default())
    }

    /// Returns the [`RoleSession`] for `bundle` in `context` (creating a Context-scoped
    /// session on demand for Context-isolated bundles so sibling Contexts never overwrite
    /// each other's live link).
    pub fn session_in(&self, bundle: &str, context: &ContextId) -> Option<RoleSession> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        ensure_context_entry(&mut guard, bundle, context)
    }

    /// Returns all currently instantiated role sessions across bundles and Contexts.
    pub fn sessions(&self) -> Vec<RoleSession> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .sessions
            .values()
            .cloned()
            .collect()
    }

    /// Returns all installed declarative [`VpnPackRole`]s sorted by bundle ID.
    pub fn vpn_packs(&self) -> Vec<VpnPackRole> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .vpn_packs
            .values()
            .cloned()
            .collect()
    }

    /// Looks up a bundle-backed [`DynTicketSource`] in the default Context by bundle ID or kind.
    pub fn ticket_source(&self, name: &str) -> Option<Arc<dyn DynTicketSource>> {
        self.ticket_source_in(name, &ContextId::default())
    }

    /// Looks up a bundle-backed [`DynTicketSource`] in `context` by bundle ID or role kind.
    pub fn ticket_source_in(
        &self,
        name: &str,
        context: &ContextId,
    ) -> Option<Arc<dyn DynTicketSource>> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let bundle_id = find_bundle_for(&guard, name, |t| {
            t.ticket.as_ref().map(|r| r.describe.kind.as_str())
        })?;
        let key = effective_key(&guard, &bundle_id, context)?;
        ensure_context_entry(&mut guard, &bundle_id, &key.1)?;
        guard.tickets.get(&key).cloned()
    }

    /// Returns the first registered bundle-backed [`DynTicketSource`] in the default Context.
    pub fn any_ticket_source(&self) -> Option<Arc<dyn DynTicketSource>> {
        self.any_ticket_source_in(&ContextId::default())
    }

    /// Returns a bundle-backed [`DynTicketSource`] scoped to `context`, preferring one whose
    /// session is actively serving in `context`.
    pub fn any_ticket_source_in(&self, context: &ContextId) -> Option<Arc<dyn DynTicketSource>> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let candidates: Vec<String> = guard
            .templates
            .iter()
            .filter(|(_, t)| t.ticket.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        pick_in_context(&mut guard, &candidates, context, |s, k| {
            s.tickets.get(k).cloned()
        })
    }

    /// Looks up a bundle-backed [`DynCodeHost`] in the default Context by bundle ID or kind.
    pub fn code_host(&self, name: &str) -> Option<Arc<dyn DynCodeHost>> {
        self.code_host_in(name, &ContextId::default())
    }

    /// Looks up a bundle-backed [`DynCodeHost`] in `context` by bundle ID or role kind.
    pub fn code_host_in(&self, name: &str, context: &ContextId) -> Option<Arc<dyn DynCodeHost>> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let bundle_id = find_bundle_for(&guard, name, |t| {
            t.code.as_ref().map(|r| r.describe.kind.as_str())
        })?;
        let key = effective_key(&guard, &bundle_id, context)?;
        ensure_context_entry(&mut guard, &bundle_id, &key.1)?;
        guard.code.get(&key).cloned()
    }

    /// Returns the first registered bundle-backed [`DynCodeHost`] in the default Context.
    pub fn any_code_host(&self) -> Option<Arc<dyn DynCodeHost>> {
        self.any_code_host_in(&ContextId::default())
    }

    /// Returns a bundle-backed [`DynCodeHost`] scoped to `context`, preferring one whose
    /// session is actively serving in `context`.
    pub fn any_code_host_in(&self, context: &ContextId) -> Option<Arc<dyn DynCodeHost>> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let candidates: Vec<String> = guard
            .templates
            .iter()
            .filter(|(_, t)| t.code.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        pick_in_context(&mut guard, &candidates, context, |s, k| {
            s.code.get(k).cloned()
        })
    }

    /// Returns a bundle-backed [`DynCodeHost`] scoped to `context` only when its session is
    /// actively serving in `context`.
    pub fn serving_code_host_in(&self, context: &ContextId) -> Option<Arc<dyn DynCodeHost>> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let candidates: Vec<String> = guard
            .templates
            .iter()
            .filter(|(_, t)| t.code.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        for id in &candidates {
            if let Some(key) = effective_key(&guard, id, context) {
                let _ = ensure_context_entry(&mut guard, id, &key.1);
                if guard.sessions.get(&key).is_some_and(RoleSession::serving) {
                    return guard.code.get(&key).cloned();
                }
            }
        }
        None
    }

    /// Looks up a bundle-backed [`DynArtifactRegistry`] in the default Context by bundle ID or kind.
    pub fn artifact_registry(&self, name: &str) -> Option<Arc<dyn DynArtifactRegistry>> {
        self.artifact_registry_in(name, &ContextId::default())
    }

    /// Looks up a bundle-backed [`DynArtifactRegistry`] in `context` by bundle ID or role kind.
    pub fn artifact_registry_in(
        &self,
        name: &str,
        context: &ContextId,
    ) -> Option<Arc<dyn DynArtifactRegistry>> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let bundle_id = find_bundle_for(&guard, name, |t| {
            t.registry.as_ref().map(|r| r.describe.kind.as_str())
        })?;
        let key = effective_key(&guard, &bundle_id, context)?;
        ensure_context_entry(&mut guard, &bundle_id, &key.1)?;
        guard.registries.get(&key).cloned()
    }

    /// Returns the first registered bundle-backed [`DynArtifactRegistry`] in the default Context.
    pub fn any_artifact_registry(&self) -> Option<Arc<dyn DynArtifactRegistry>> {
        self.any_artifact_registry_in(&ContextId::default())
    }

    /// Returns a bundle-backed [`DynArtifactRegistry`] scoped to `context`, preferring one whose
    /// session is actively serving in `context`.
    pub fn any_artifact_registry_in(
        &self,
        context: &ContextId,
    ) -> Option<Arc<dyn DynArtifactRegistry>> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let candidates: Vec<String> = guard
            .templates
            .iter()
            .filter(|(_, t)| t.registry.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        pick_in_context(&mut guard, &candidates, context, |s, k| {
            s.registries.get(k).cloned()
        })
    }

    /// Looks up a bundle-backed [`DynIngressProvider`] in the default Context by bundle ID or kind.
    pub fn ingress_provider(&self, name: &str) -> Option<Arc<dyn DynIngressProvider>> {
        self.ingress_provider_in(name, &ContextId::default())
    }

    /// Looks up a bundle-backed [`DynIngressProvider`] in `context` by bundle ID or role kind.
    pub fn ingress_provider_in(
        &self,
        name: &str,
        context: &ContextId,
    ) -> Option<Arc<dyn DynIngressProvider>> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let bundle_id = find_bundle_for(&guard, name, |t| {
            t.ingress.as_ref().map(|r| r.describe.kind.as_str())
        })?;
        let key = effective_key(&guard, &bundle_id, context)?;
        ensure_context_entry(&mut guard, &bundle_id, &key.1)?;
        guard.ingress.get(&key).cloned()
    }

    /// Returns a bundle-backed [`DynIngressProvider`] scoped to `context`, preferring one whose
    /// session is actively serving in `context`.
    pub fn any_ingress_provider_in(
        &self,
        context: &ContextId,
    ) -> Option<Arc<dyn DynIngressProvider>> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let candidates: Vec<String> = guard
            .templates
            .iter()
            .filter(|(_, t)| t.ingress.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        pick_in_context(&mut guard, &candidates, context, |s, k| {
            s.ingress.get(k).cloned()
        })
    }

    pub fn is_empty(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .templates
            .is_empty()
    }
}

fn find_bundle_for(
    state: &RoleState,
    name: &str,
    kind_of: impl Fn(&BundleRoleTemplate) -> Option<&str>,
) -> Option<String> {
    if let Some(tpl) = state.templates.get(name)
        && kind_of(tpl).is_some()
    {
        return Some(name.to_owned());
    }
    state
        .templates
        .iter()
        .find(|(_, tpl)| kind_of(tpl) == Some(name))
        .map(|(id, _)| id.clone())
}

fn effective_key(
    state: &RoleState,
    bundle: &str,
    context: &ContextId,
) -> Option<(String, ContextId)> {
    let tpl = state.templates.get(bundle)?;
    let ctx = if tpl.context_isolated {
        context.clone()
    } else {
        ContextId::default()
    };
    Some((bundle.to_owned(), ctx))
}

fn pick_in_context<T>(
    state: &mut RoleState,
    candidates: &[String],
    context: &ContextId,
    get: impl Fn(&RoleState, &(String, ContextId)) -> Option<T>,
) -> Option<T> {
    let mut keys = Vec::with_capacity(candidates.len());
    for id in candidates {
        if let Some(key) = effective_key(state, id, context) {
            let _ = ensure_context_entry(state, id, &key.1);
            keys.push(key);
        }
    }
    if let Some(key) = keys
        .iter()
        .find(|k| state.sessions.get(*k).is_some_and(RoleSession::serving))
    {
        return get(state, key);
    }
    keys.first().and_then(|k| get(state, k))
}

fn ensure_context_entry(
    state: &mut RoleState,
    bundle: &str,
    context: &ContextId,
) -> Option<RoleSession> {
    let tpl = state.templates.get(bundle)?.clone();
    let effective_ctx = if tpl.context_isolated {
        context.clone()
    } else {
        ContextId::default()
    };
    let key = (bundle.to_owned(), effective_ctx);
    let http = state.http.clone();
    let session = state
        .sessions
        .entry(key.clone())
        .or_insert_with(|| {
            RoleSession::with_options(
                bundle,
                RoleSessionOptions {
                    forbidden: tpl.forbidden.clone(),
                    third_party: tpl.trust == Trust::Untrusted,
                    http,
                    ..RoleSessionOptions::default()
                },
            )
        })
        .clone();
    install_adapters(state, &key, &tpl, &session);
    Some(session)
}

fn install_adapters(
    state: &mut RoleState,
    key: &(String, ContextId),
    tpl: &BundleRoleTemplate,
    session: &RoleSession,
) {
    match &tpl.ticket {
        Some(role) => {
            state.tickets.insert(
                key.clone(),
                Arc::new(RemoteTicketSource::new(role.clone(), session.clone())),
            );
        }
        None => {
            state.tickets.remove(key);
        }
    }
    match &tpl.code {
        Some(role) => {
            state.code.insert(
                key.clone(),
                Arc::new(RemoteCodeHost::new(role.clone(), session.clone())),
            );
        }
        None => {
            state.code.remove(key);
        }
    }
    match &tpl.registry {
        Some(role) => {
            state.registries.insert(
                key.clone(),
                Arc::new(RemoteArtifactRegistry::new(role.clone(), session.clone())),
            );
        }
        None => {
            state.registries.remove(key);
        }
    }
    match &tpl.ingress {
        Some(role) => {
            state.ingress.insert(
                key.clone(),
                Arc::new(RemoteIngressProvider::new(role.clone(), session.clone())),
            );
        }
        None => {
            state.ingress.remove(key);
        }
    }
}

fn register_entry(state: &mut RoleState, installed: &Installed, forbidden: &Forbidden) {
    let ticket = installed.manifest.ticket_role().cloned();
    let code = installed.manifest.code_role().cloned();
    let registry = installed.manifest.registry_role().cloned();
    let ingress = installed.manifest.ingress_role().cloned();
    let vpn_pack = installed.manifest.vpn_pack_role().cloned();
    let id = installed.manifest.id().to_owned();
    match vpn_pack {
        Some(role) => {
            state.vpn_packs.insert(id.clone(), role);
        }
        None => {
            state.vpn_packs.remove(&id);
        }
    }
    if ticket.is_none() && code.is_none() && registry.is_none() && ingress.is_none() {
        state.templates.remove(&id);
        state.tickets.retain(|(b, _), _| b != &id);
        state.code.retain(|(b, _), _| b != &id);
        state.registries.retain(|(b, _), _| b != &id);
        state.ingress.retain(|(b, _), _| b != &id);
        return;
    }
    let tpl = BundleRoleTemplate {
        ticket,
        code,
        registry,
        ingress,
        trust: installed.trust,
        forbidden: forbidden.clone(),
        context_isolated: installed.manifest.is_context_isolated(),
    };
    let trust_changed = state
        .templates
        .get(&id)
        .is_some_and(|t| t.trust != installed.trust);
    state.templates.insert(id.clone(), tpl.clone());
    let mut contexts: Vec<ContextId> = state
        .sessions
        .keys()
        .filter(|(b, _)| b == &id)
        .map(|(_, c)| c.clone())
        .collect();
    // A hot upgrade that changes the trust tier must not keep sessions built for the old one:
    // each holds the old `third_party` flag, so they go and are rebuilt below.
    if trust_changed {
        state.sessions.retain(|(b, _), _| b != &id);
    }
    if contexts.is_empty() {
        contexts.push(ContextId::default());
    }
    for ctx in contexts {
        let _ = ensure_context_entry(state, &id, &ctx);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::manifest::Manifest;

    fn installed(trust: Trust) -> Installed {
        let cfg_schema = json!({"type": "object"});
        let cfg_digest = sw_digest::digest::<sw_digest::Schema>(&cfg_schema.to_string())
            .expect("digest")
            .to_string();
        let manifest = json!({
            "bundle": "tier-pack",
            "version": "1.0.0",
            "publisher": "acme",
            "host": "subprocess",
            "host_protocol": {"min": 2, "max": 2},
            "platforms": ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"],
            "configuration": cfg_digest,
            "secrets": [],
            "devices": [],
            "permissions": [],
            "network": [],
            "optional": [],
            "requires": [],
            "limits": {"in_flight": 1},
            "code_role": {"kind": "tier-git", "verbs": ["resolve"], "class": "evidence_only"},
            "provides": []
        });
        let schemas = BTreeMap::from([(cfg_digest, cfg_schema)]);
        Installed {
            manifest: Manifest::read(&manifest.to_string(), &schemas).expect("manifest"),
            executable: "/nonexistent/tier-pack".into(),
            executable_sha256: "0".repeat(64),
            trust,
            generation: sw_digest::digest::<BundleKind>("{}").expect("generation"),
            limits: crate::scope::Limits::default(),
            dir: "/nonexistent".into(),
            signer: None,
            conformance: None,
        }
    }

    /// The session's `third_party` flag is what bounds and labels an untrusted bundle's
    /// output. A session kept across a trust change went on serving under the old tier.
    #[test]
    fn a_hot_upgrade_that_changes_the_trust_tier_rebuilds_the_bundles_sessions() {
        let third_party = |roles: &Roles| {
            let session = roles
                .session_in("tier-pack", &ContextId::default())
                .expect("session");
            format!("{session:?}").contains("third_party: true")
        };
        let forbidden = Forbidden::default();
        let roles = Roles::from_installed(
            &[installed(Trust::Trusted)],
            &BTreeMap::new(),
            forbidden.clone(),
        );
        assert!(!third_party(&roles));

        roles.refresh_bundle(&installed(Trust::Untrusted), &forbidden);
        assert!(
            third_party(&roles),
            "the trusted session outlived the downgrade"
        );
        assert!(roles.code_host("tier-git").is_some());

        roles.refresh_bundle(&installed(Trust::Trusted), &forbidden);
        assert!(
            !third_party(&roles),
            "the untrusted session outlived the upgrade"
        );
    }
}
