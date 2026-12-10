//! Daemon-side role sessions for installed bundles declaring `ticket_role`, `code_role`, or
//! `registry_role`.
//!
//! Mirrors [`crate::provider::Providers`]: each bundle declaring at least one pack role gets a
//! Context-scoped [`RoleSession`] wrapped by [`RemoteTicketSource`], [`RemoteCodeHost`], and/or
//! [`RemoteArtifactRegistry`]. Context-isolated bundles keep independent sessions per
//! `(bundle_id, ContextId)` so starting a pack in `beta` never overwrites `alpha`'s live link;
//! shared stateless bundles share the default Context session.

mod kinds;
mod routing;

pub use kinds::{REGISTERED_ROLE_KINDS, RoleKind};

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use jiff::Timestamp;
use sw_bundle::code_role::{CodeRole, DynCodeHost};
use sw_bundle::ingress_role::{DynIngressProvider, IngressRole};
use sw_bundle::registry_role::{DynArtifactRegistry, RegistryRole};
use sw_bundle::ticket_role::{DynTicketSource, TicketMatchers, TicketRole};
use sw_bundle::vpn_pack_role::VpnPackRole;
use sw_bundle::{
    Forbidden, RemoteArtifactRegistry, RemoteCodeHost, RemoteIngressProvider, RemoteTicketSource,
    RoleSession, RoleSessionOptions,
};
use sw_compute::UnixHttp;
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::{ContextId, Reason};

use crate::installed::{Installed, Trust};

/// Hook binding a daemon single-owner idle wake onto every existing and newly created
/// [`RoleSession`].
pub(crate) type RoleWakeBinder = Arc<dyn Fn(&str, &ContextId, &RoleSession) + Send + Sync>;

#[derive(Clone)]
struct BundleRoleTemplate {
    ticket: Option<TicketRole>,
    ticket_matchers: TicketMatchers,
    code: Option<CodeRole>,
    registry: Option<RegistryRole>,
    ingress: Option<IngressRole>,
    trust: Trust,
    forbidden: Forbidden,
    context_isolated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RoleKindSlot {
    Ticket,
    Code,
    Registry,
    Ingress,
}

#[derive(Default)]
struct RoleState {
    http: Option<Arc<dyn UnixHttp>>,
    wake_binder: Option<RoleWakeBinder>,
    templates: BTreeMap<String, BundleRoleTemplate>,
    /// Per-Context template overrides (`Some(tpl)`) and scoped-removal tombstones (`None`)
    /// so upgrading or removing a bundle in one Context never leaks into or recreates adapters
    /// for sibling Contexts (Phase 5 / P1 #9).
    context_templates: BTreeMap<(String, ContextId), Option<BundleRoleTemplate>>,
    /// O(log N) `(role_slot, kind_name) -> bundle_id` index populated at register/refresh.
    kind_index: BTreeMap<(RoleKindSlot, String), String>,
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
            register_entry(&mut state, inst, &forbidden, None);
        }
        Self {
            state: Arc::new(RwLock::new(state)),
        }
    }

    /// Registers or refreshes role adapters for `installed` (e.g. after hot-upgrade),
    /// preserving any existing per-Context [`RoleSession`]s for the bundle ID.
    pub fn refresh_bundle(&self, installed: &Installed, forbidden: &Forbidden) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        register_entry(&mut guard, installed, forbidden, None);
    }

    /// Refreshes role adapters for `installed` targeting `target_context`, keeping sibling
    /// Contexts actively serving an older pinned generation bound to their own matchers.
    pub fn refresh_bundle_in(
        &self,
        installed: &Installed,
        forbidden: &Forbidden,
        target_context: &ContextId,
    ) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        register_entry(&mut guard, installed, forbidden, Some(target_context));
    }

    /// Synchronizes the host-global `vpn_packs` table from an active generation change
    /// (live upgrade/rollback), kept separate from Context-scoped pin restores so a sibling
    /// Context pin never mutates global VPN pack availability.
    pub fn sync_vpn_pack(&self, installed: &Installed) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let id = installed.manifest.id().to_owned();
        match installed.manifest.vpn_pack_role().cloned() {
            Some(role) => {
                guard.vpn_packs.insert(id, role);
            }
            None => {
                guard.vpn_packs.remove(&id);
            }
        }
    }

    /// Registers `binder` to attach a single-owner idle wake callback to all existing and
    /// future [`RoleSession`]s.
    pub(crate) fn set_wake_binder(&self, binder: RoleWakeBinder) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        for ((bundle, ctx), session) in &guard.sessions {
            binder(bundle, ctx, session);
        }
        guard.wake_binder = Some(binder);
    }

    /// Whether a role session for `(bundle, context)` currently has a live serving link.
    pub(crate) fn is_serving_in(&self, bundle: &str, context: &ContextId) -> bool {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        effective_key(&guard, bundle, context)
            .and_then(|key| guard.sessions.get(&key))
            .is_some_and(RoleSession::serving)
    }

    /// Returns the [`sw_bundle::AvailabilityHandle`] for an already-created role session.
    pub(crate) fn availability_in(
        &self,
        bundle: &str,
        context: &ContextId,
    ) -> Option<sw_bundle::AvailabilityHandle> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let key = effective_key(&guard, bundle, context)?;
        guard.sessions.get(&key).map(RoleSession::availability)
    }

    /// Marks the role session for `(bundle, context)` unavailable (epoch-fenced), waking any
    /// callers waiting for a process to attach.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mark_unavailable_in(
        &self,
        bundle: &str,
        context: &ContextId,
        reason: Reason,
        detail: Arc<str>,
        generation: Option<String>,
        since: Timestamp,
        fenced_epoch: Option<u64>,
    ) {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let Some(key) = effective_key(&guard, bundle, context) else {
            return;
        };
        if let Some(session) = guard.sessions.get(&key) {
            session.availability().mark_unavailable(
                reason,
                detail,
                generation,
                since,
                fenced_epoch,
            );
        }
    }

    /// Marks the role session for `(bundle, context)` explicitly stopped by an operator.
    pub(crate) fn mark_stopped_in(&self, bundle: &str, context: &ContextId) {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(key) = effective_key(&guard, bundle, context)
            && let Some(session) = guard.sessions.get(&key)
        {
            session.availability().mark_stopped();
        }
    }

    /// Returns the [`RoleSession`] for `bundle` in `context` (read-lock fast path when warm).
    pub fn session_in(&self, bundle: &str, context: &ContextId) -> Option<RoleSession> {
        {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let key = effective_key(&guard, bundle, context)?;
            if let Some(session) = guard.sessions.get(&key) {
                return Some(session.clone());
            }
        }
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        ensure_context_entry(&mut guard, bundle, context)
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
        self.lookup_named(
            RoleKindSlot::Ticket,
            name,
            context,
            |t| t.ticket.is_some(),
            |s, k| s.tickets.get(k).cloned(),
        )
    }

    /// Returns a bundle-backed [`DynTicketSource`] scoped to `context`, preferring one whose
    /// session is actively serving in `context` (read-lock fast path when warm).
    pub fn any_ticket_source_in(&self, context: &ContextId) -> Option<Arc<dyn DynTicketSource>> {
        self.lookup_any(
            context,
            |t| t.ticket.is_some(),
            |s, k| s.tickets.get(k).cloned(),
        )
    }

    /// Looks up a bundle-backed [`DynCodeHost`] in the default Context by bundle ID or kind.
    pub fn code_host(&self, name: &str) -> Option<Arc<dyn DynCodeHost>> {
        self.code_host_in(name, &ContextId::default())
    }

    /// Looks up a bundle-backed [`DynCodeHost`] in `context` by bundle ID or role kind.
    pub fn code_host_in(&self, name: &str, context: &ContextId) -> Option<Arc<dyn DynCodeHost>> {
        self.lookup_named(
            RoleKindSlot::Code,
            name,
            context,
            |t| t.code.is_some(),
            |s, k| s.code.get(k).cloned(),
        )
    }

    /// Returns a bundle-backed [`DynCodeHost`] scoped to `context`, preferring one whose
    /// session is actively serving in `context`.
    pub fn any_code_host_in(&self, context: &ContextId) -> Option<Arc<dyn DynCodeHost>> {
        self.lookup_any(context, |t| t.code.is_some(), |s, k| s.code.get(k).cloned())
    }

    /// Returns a bundle-backed [`DynCodeHost`] scoped to `context` only when its session is
    /// actively serving in `context` (read-lock fast path — zero allocations).
    pub fn serving_code_host_in(&self, context: &ContextId) -> Option<Arc<dyn DynCodeHost>> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        for (id, tpl) in &guard.templates {
            if tpl.code.is_none() {
                continue;
            }
            let ctx = if tpl.context_isolated {
                context.clone()
            } else {
                ContextId::default()
            };
            let key = (id.clone(), ctx);
            if guard.sessions.get(&key).is_some_and(RoleSession::serving)
                && let Some(host) = guard.code.get(&key)
            {
                return Some(Arc::clone(host));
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
        self.lookup_named(
            RoleKindSlot::Registry,
            name,
            context,
            |t| t.registry.is_some(),
            |s, k| s.registries.get(k).cloned(),
        )
    }

    /// Returns a bundle-backed [`DynArtifactRegistry`] scoped to `context`, preferring one whose
    /// session is actively serving in `context`.
    pub fn any_artifact_registry_in(
        &self,
        context: &ContextId,
    ) -> Option<Arc<dyn DynArtifactRegistry>> {
        self.lookup_any(
            context,
            |t| t.registry.is_some(),
            |s, k| s.registries.get(k).cloned(),
        )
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
        self.lookup_named(
            RoleKindSlot::Ingress,
            name,
            context,
            |t| t.ingress.is_some(),
            |s, k| s.ingress.get(k).cloned(),
        )
    }

    fn lookup_named<T>(
        &self,
        slot: RoleKindSlot,
        name: &str,
        context: &ContextId,
        has_role: impl Fn(&BundleRoleTemplate) -> bool,
        get: impl Fn(&RoleState, &(String, ContextId)) -> Option<T>,
    ) -> Option<T> {
        // Read-lock fast path (Performance Gate P1): O(log N) kind index, zero write lock,
        // and zero adapter allocations on warm lookups.
        {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let bundle_id = routing::find_bundle_for(&guard, slot, name, context, &has_role)?;
            let key = effective_key(&guard, &bundle_id, context)?;
            if let Some(found) = get(&guard, &key) {
                return Some(found);
            }
        }
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let bundle_id = routing::find_bundle_for(&guard, slot, name, context, &has_role)?;
        let key = effective_key(&guard, &bundle_id, context)?;
        ensure_context_entry(&mut guard, &bundle_id, &key.1)?;
        get(&guard, &key)
    }

    fn lookup_any<T>(
        &self,
        context: &ContextId,
        has_role: impl Fn(&BundleRoleTemplate) -> bool,
        get: impl Fn(&RoleState, &(String, ContextId)) -> Option<T>,
    ) -> Option<T> {
        // Read-lock fast path: check for an already-serving or warm entry without taking a
        // write lock or allocating adapters.
        let missing_first: Option<(String, ContextId)> = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let mut first_warm = None;
            let mut first_missing = None;
            for id in routing::known_bundle_ids(&guard) {
                let Some(tpl) = routing::effective_template(&guard, &id, context) else {
                    continue;
                };
                if !has_role(tpl) {
                    continue;
                }
                let ctx = if tpl.context_isolated {
                    context.clone()
                } else {
                    ContextId::default()
                };
                let key = (id, ctx);
                if guard.sessions.get(&key).is_some_and(RoleSession::serving)
                    && let Some(found) = get(&guard, &key)
                {
                    return Some(found);
                }
                if first_warm.is_none()
                    && let Some(found) = get(&guard, &key)
                {
                    first_warm = Some(found);
                } else if first_missing.is_none() && !guard.sessions.contains_key(&key) {
                    first_missing = Some(key);
                }
            }
            if let Some(found) = first_warm {
                return Some(found);
            }
            first_missing
        };
        let (bundle_id, eff_ctx) = missing_first?;
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        ensure_context_entry(&mut guard, &bundle_id, &eff_ctx)?;
        get(&guard, &(bundle_id, eff_ctx))
    }
}

fn effective_key(
    state: &RoleState,
    bundle: &str,
    context: &ContextId,
) -> Option<(String, ContextId)> {
    let tpl = routing::effective_template(state, bundle, context)?;
    let ctx = if tpl.context_isolated {
        context.clone()
    } else {
        ContextId::default()
    };
    Some((bundle.to_owned(), ctx))
}

fn ensure_context_entry(
    state: &mut RoleState,
    bundle: &str,
    context: &ContextId,
) -> Option<RoleSession> {
    let tpl = routing::effective_template(state, bundle, context)?.clone();
    let effective_ctx = if tpl.context_isolated {
        context.clone()
    } else {
        ContextId::default()
    };
    let key = (bundle.to_owned(), effective_ctx.clone());
    let mut created = false;
    let http = state.http.clone();
    let session = state
        .sessions
        .entry(key.clone())
        .or_insert_with(|| {
            created = true;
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
    if created {
        if let Some(binder) = &state.wake_binder {
            binder(bundle, &effective_ctx, &session);
        }
        install_adapters(state, &key, &tpl, &session);
    }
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
                Arc::new(
                    RemoteTicketSource::new(role.clone(), session.clone())
                        .with_matchers(tpl.ticket_matchers.clone()),
                ),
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

fn register_entry(
    state: &mut RoleState,
    installed: &Installed,
    forbidden: &Forbidden,
    target_context: Option<&ContextId>,
) {
    let ticket = installed.manifest.ticket_role().cloned();
    let ticket_matchers = installed.manifest.ticket_matchers().clone();
    let code = installed.manifest.code_role().cloned();
    let registry = installed.manifest.registry_role().cloned();
    let ingress = installed.manifest.ingress_role().cloned();
    let vpn_pack = installed.manifest.vpn_pack_role().cloned();
    let id = installed.manifest.id().to_owned();
    // Only the global active generation owns the host-global `vpn_packs` table; Context-scoped
    // pin restores/refreshes must never mutate what other Contexts see.
    if target_context.is_none() {
        match vpn_pack {
            Some(role) => {
                state.vpn_packs.insert(id.clone(), role);
            }
            None => {
                state.vpn_packs.remove(&id);
            }
        }
    }
    if ticket.is_none() && code.is_none() && registry.is_none() && ingress.is_none() {
        routing::clear_bundle_adapters(state, &id, target_context);
        return;
    }
    let tpl = BundleRoleTemplate {
        ticket,
        ticket_matchers,
        code,
        registry,
        ingress,
        trust: installed.trust,
        forbidden: forbidden.clone(),
        context_isolated: installed.manifest.is_context_isolated(),
    };
    let trust_changed = routing::record_role_template(state, &id, &tpl, target_context);
    if let Some(r) = &tpl.ticket {
        state
            .kind_index
            .insert((RoleKindSlot::Ticket, r.describe.kind.clone()), id.clone());
    }
    if let Some(r) = &tpl.code {
        state
            .kind_index
            .insert((RoleKindSlot::Code, r.describe.kind.clone()), id.clone());
    }
    if let Some(r) = &tpl.registry {
        state.kind_index.insert(
            (RoleKindSlot::Registry, r.describe.kind.clone()),
            id.clone(),
        );
    }
    if let Some(r) = &tpl.ingress {
        state
            .kind_index
            .insert((RoleKindSlot::Ingress, r.describe.kind.clone()), id.clone());
    }
    let mut contexts: Vec<ContextId> = state
        .sessions
        .keys()
        .filter(|(b, _)| b == &id)
        .map(|(_, c)| c.clone())
        .collect();
    // A hot upgrade that changes the trust tier must not keep sessions built for the old one:
    // scope session invalidation to `target_context` when upgrading a single Context so sibling
    // pinned Contexts keep their older generation's sessions and adapters untouched.
    if trust_changed {
        if let Some(target_ctx) = target_context {
            let key_ctx = if tpl.context_isolated {
                target_ctx.clone()
            } else {
                ContextId::default()
            };
            state.sessions.remove(&(id.clone(), key_ctx));
        } else {
            state.sessions.retain(|(b, _), _| b != &id);
        }
    }
    if contexts.is_empty() {
        contexts.push(target_context.cloned().unwrap_or_default());
    } else if let Some(target_ctx) = target_context
        && !contexts.contains(target_ctx)
    {
        contexts.push(target_ctx.clone());
    }
    for ctx in contexts {
        let effective_ctx = if tpl.context_isolated {
            ctx.clone()
        } else {
            ContextId::default()
        };
        let target_effective = target_context.map(|t| {
            if tpl.context_isolated {
                t.clone()
            } else {
                ContextId::default()
            }
        });
        let should_refresh = match &target_effective {
            Some(t) => t == &effective_ctx,
            None => true,
        };
        if !should_refresh {
            continue;
        }
        let existed = state
            .sessions
            .contains_key(&(id.clone(), effective_ctx.clone()));
        if let Some(session) = ensure_context_entry(state, &id, &ctx)
            && (existed || target_effective.is_some())
        {
            install_adapters(state, &(id.clone(), effective_ctx), &tpl, &session);
        }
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

    /// Performance Gate P1: warm lookups take the read lock and reuse the exact same adapter
    /// `Arc` without reallocating via `install_adapters`.
    #[test]
    fn warm_role_lookup_reuses_adapter_arc_without_reallocation() {
        let forbidden = Forbidden::default();
        let roles =
            Roles::from_installed(&[installed(Trust::Trusted)], &BTreeMap::new(), forbidden);
        let ctx = ContextId::default();
        let first = roles.any_code_host_in(&ctx).expect("first lookup");
        let second = roles.any_code_host_in(&ctx).expect("second lookup");
        let named = roles.code_host_in("tier-git", &ctx).expect("named lookup");
        assert!(Arc::ptr_eq(&first, &second), "warm any_* must reuse Arc");
        assert!(
            Arc::ptr_eq(&first, &named),
            "warm named lookup must reuse Arc"
        );
    }
}
