//! Multi-source ticket role enumeration and versioned matcher routing (Phase 5).

use std::sync::{Arc, PoisonError};

use sw_bundle::RoleSession;
use sw_bundle::ticket_role::{DynTicketSource, TicketMatch};
use sw_kernel::ContextId;

use super::{Roles, ensure_context_entry};

impl Roles {
    /// Whether any installed bundle declares a `ticket_role`.
    pub fn has_any_ticket_role(&self) -> bool {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard.templates.values().any(|t| t.ticket.is_some())
            || guard
                .context_templates
                .values()
                .any(|o| o.as_ref().is_some_and(|t| t.ticket.is_some()))
    }

    /// Returns the distinct declared `ticket_role` kinds visible in `context`.
    pub fn ticket_role_kinds_in(&self, context: &ContextId) -> Vec<String> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut kinds: Vec<String> = known_bundle_ids(&guard)
            .into_iter()
            .filter_map(|id| {
                effective_template(&guard, &id, context)
                    .and_then(|t| t.ticket.as_ref().map(|r| r.describe.kind.clone()))
            })
            .collect();
        kinds.sort();
        kinds.dedup();
        kinds
    }

    /// Returns all bundle-backed [`DynTicketSource`]s available in `context`, ordered with
    /// actively serving sessions first so a healthy resolver is never masked by an unrelated
    /// non-serving or broken sibling (Phase 5).
    pub fn ticket_sources_in(&self, context: &ContextId) -> Vec<Arc<dyn DynTicketSource>> {
        let missing: Vec<(String, ContextId)> = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let mut missing = Vec::new();
            for id in known_bundle_ids(&guard) {
                let Some(tpl) = effective_template(&guard, &id, context) else {
                    continue;
                };
                if tpl.ticket.is_none() {
                    continue;
                }
                let eff_ctx = if tpl.context_isolated {
                    context.clone()
                } else {
                    ContextId::default()
                };
                let key = (id, eff_ctx);
                if !guard.tickets.contains_key(&key) {
                    missing.push(key);
                }
            }
            missing
        };
        if !missing.is_empty() {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            for (bundle_id, eff_ctx) in missing {
                let _ = ensure_context_entry(&mut guard, &bundle_id, &eff_ctx);
            }
        }
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut serving = Vec::new();
        let mut other = Vec::new();
        for id in known_bundle_ids(&guard) {
            let Some(tpl) = effective_template(&guard, &id, context) else {
                continue;
            };
            if tpl.ticket.is_none() {
                continue;
            }
            let eff_ctx = if tpl.context_isolated {
                context.clone()
            } else {
                ContextId::default()
            };
            let key = (id, eff_ctx);
            if let Some(src) = guard.tickets.get(&key) {
                if guard.sessions.get(&key).is_some_and(RoleSession::serving) {
                    serving.push(Arc::clone(src));
                } else {
                    other.push(Arc::clone(src));
                }
            }
        }
        serving.extend(other);
        serving
    }
}

pub(super) fn known_bundle_ids(state: &super::RoleState) -> Vec<String> {
    let mut ids: std::collections::BTreeSet<String> = state.templates.keys().cloned().collect();
    for (b, _) in state.context_templates.keys() {
        ids.insert(b.clone());
    }
    ids.into_iter().collect()
}

pub(super) fn effective_template<'a>(
    state: &'a super::RoleState,
    id: &str,
    context: &ContextId,
) -> Option<&'a super::BundleRoleTemplate> {
    if let Some(override_opt) = state
        .context_templates
        .get(&(id.to_owned(), context.clone()))
    {
        return override_opt.as_ref();
    }
    state.templates.get(id)
}

fn template_matches_kind(
    tpl: &super::BundleRoleTemplate,
    slot: super::RoleKindSlot,
    name: &str,
) -> bool {
    match slot {
        super::RoleKindSlot::Ticket => tpl.ticket.as_ref().is_some_and(|r| r.describe.kind == name),
        super::RoleKindSlot::Code => tpl.code.as_ref().is_some_and(|r| r.describe.kind == name),
        super::RoleKindSlot::Registry => tpl
            .registry
            .as_ref()
            .is_some_and(|r| r.describe.kind == name),
        super::RoleKindSlot::Ingress => tpl
            .ingress
            .as_ref()
            .is_some_and(|r| r.describe.kind == name),
    }
}

pub(super) fn find_bundle_for(
    state: &super::RoleState,
    slot: super::RoleKindSlot,
    name: &str,
    context: &ContextId,
    has_role: impl Fn(&super::BundleRoleTemplate) -> bool,
) -> Option<String> {
    if let Some(tpl) = effective_template(state, name, context)
        && has_role(tpl)
    {
        return Some(name.to_owned());
    }
    if let Some(id) = state.kind_index.get(&(slot, name.to_owned()))
        && effective_template(state, id, context)
            .is_some_and(|tpl| has_role(tpl) && template_matches_kind(tpl, slot, name))
    {
        return Some(id.clone());
    }
    for id in known_bundle_ids(state) {
        let Some(tpl) = effective_template(state, &id, context) else {
            continue;
        };
        if has_role(tpl) && template_matches_kind(tpl, slot, name) {
            return Some(id);
        }
    }
    None
}

pub(super) fn record_role_template(
    state: &mut super::RoleState,
    id: &str,
    tpl: &super::BundleRoleTemplate,
    target_context: Option<&ContextId>,
) -> bool {
    let prev_tpl = target_context
        .and_then(|t| effective_template(state, id, t).cloned())
        .or_else(|| state.templates.get(id).cloned());
    let trust_changed = prev_tpl.as_ref().is_some_and(|t| t.trust != tpl.trust);
    if let Some(target_ctx) = target_context {
        let target_eff = if tpl.context_isolated {
            target_ctx.clone()
        } else {
            ContextId::default()
        };
        if let Some(global_tpl) = state.templates.get(id).cloned() {
            let sibling_ctxs: Vec<ContextId> = state
                .sessions
                .keys()
                .filter(|(b, c)| b == id && c != &target_eff)
                .map(|(_, c)| c.clone())
                .collect();
            for sib in sibling_ctxs {
                state
                    .context_templates
                    .entry((id.to_owned(), sib))
                    .or_insert_with(|| Some(global_tpl.clone()));
            }
        }
        state
            .context_templates
            .insert((id.to_owned(), target_eff), Some(tpl.clone()));
        state
            .templates
            .entry(id.to_owned())
            .or_insert_with(|| tpl.clone());
    } else {
        state.context_templates.retain(|(b, _), _| b != id);
        state.templates.insert(id.to_owned(), tpl.clone());
        state.kind_index.retain(|_, b| b != id);
    }
    trust_changed
}

pub(super) fn clear_bundle_adapters(
    state: &mut super::RoleState,
    id: &str,
    target_context: Option<&ContextId>,
) {
    if let Some(target_ctx) = target_context {
        let key = (id.to_owned(), target_ctx.clone());
        state.tickets.remove(&key);
        state.code.remove(&key);
        state.registries.remove(&key);
        state.ingress.remove(&key);
        state.sessions.remove(&key);
        // Tombstone `(id, target_ctx)` so surviving global templates for sibling Contexts
        // can never recreate adapters in the removed target Context.
        state.context_templates.insert(key, None);
        let still_used = state.tickets.keys().any(|(b, _)| b == id)
            || state.code.keys().any(|(b, _)| b == id)
            || state.registries.keys().any(|(b, _)| b == id)
            || state.ingress.keys().any(|(b, _)| b == id);
        if !still_used {
            state.templates.remove(id);
            state.context_templates.retain(|(b, _), _| b != id);
            state.kind_index.retain(|_, b| b != id);
        }
    } else {
        state.templates.remove(id);
        state.context_templates.retain(|(b, _), _| b != id);
        state.kind_index.retain(|_, b| b != id);
        state.tickets.retain(|(b, _), _| b != id);
        state.code.retain(|(b, _), _| b != id);
        state.registries.retain(|(b, _), _| b != id);
        state.ingress.retain(|(b, _), _| b != id);
    }
}

fn explicit_source_scheme(input: &str) -> Option<&str> {
    let trimmed = input.trim();
    let (scheme, rest) = trimmed.split_once(':')?;
    let s = scheme.trim();
    if s.is_empty()
        || rest.trim().is_empty()
        || s.eq_ignore_ascii_case("http")
        || s.eq_ignore_ascii_case("https")
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(s)
}

impl Roles {
    /// Routes `input` across all `ticket_role` bundles in `context` using versioned optional
    /// matchers (`schemes`, `key_prefixes`, `hosts`) with explicit collision refusal and legacy
    /// default fallback so a healthy resolver is never masked by an unrelated broken one.
    /// When `input` names an explicit `<source>:<id>` scheme, unrelated legacy resolvers are
    /// NEVER returned as fallbacks.
    pub fn route_ticket_sources_in(
        &self,
        context: &ContextId,
        input: &str,
    ) -> Result<Vec<Arc<dyn DynTicketSource>>, String> {
        let all = self.ticket_sources_in(context);
        let explicit_scheme = explicit_source_scheme(input);
        let mut exact = Vec::new();
        let mut legacy = Vec::new();
        for src in all {
            match src
                .ticket_matchers()
                .map(|m| m.matches_input(src.kind(), input))
            {
                Some(TicketMatch::Exact) => exact.push(src),
                Some(TicketMatch::LegacyDefault) | None => {
                    if let Some(scheme) = explicit_scheme {
                        if src.kind().eq_ignore_ascii_case(scheme) {
                            exact.push(src);
                        }
                    } else {
                        legacy.push(src);
                    }
                }
                Some(TicketMatch::NoMatch) => {}
            }
        }
        if exact.len() > 1 {
            let names: Vec<String> = exact
                .iter()
                .map(|s| s.bundle_id().unwrap_or_else(|| s.kind()).to_owned())
                .collect();
            return Err(format!(
                "ambiguous ticket input {input:?} in context {:?}: matched multiple ticket roles ({})",
                context.as_str(),
                names.join(", ")
            ));
        }
        if !exact.is_empty() {
            return Ok(exact);
        }
        if explicit_scheme.is_some() {
            return Ok(Vec::new());
        }
        Ok(legacy)
    }
}
