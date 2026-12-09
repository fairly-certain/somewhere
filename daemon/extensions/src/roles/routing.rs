//! Multi-source ticket role enumeration and versioned matcher routing (Phase 5).

use std::sync::{Arc, PoisonError};

use sw_bundle::RoleSession;
use sw_bundle::ticket_role::{DynTicketSource, TicketMatch};
use sw_kernel::ContextId;

use super::{Roles, ensure_context_entry};

impl Roles {
    /// Whether any installed bundle declares a `ticket_role`.
    pub fn has_any_ticket_role(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .templates
            .values()
            .any(|t| t.ticket.is_some())
    }

    /// Returns the distinct declared `ticket_role` kinds visible in `context`.
    pub fn ticket_role_kinds_in(&self, _context: &ContextId) -> Vec<String> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut kinds: Vec<String> = guard
            .templates
            .values()
            .filter_map(|t| t.ticket.as_ref().map(|r| r.describe.kind.clone()))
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
            for (id, tpl) in &guard.templates {
                if tpl.ticket.is_none() {
                    continue;
                }
                let eff_ctx = if tpl.context_isolated {
                    context.clone()
                } else {
                    ContextId::default()
                };
                let key = (id.clone(), eff_ctx);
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
        for (id, tpl) in &guard.templates {
            if tpl.ticket.is_none() {
                continue;
            }
            let eff_ctx = if tpl.context_isolated {
                context.clone()
            } else {
                ContextId::default()
            };
            let key = (id.clone(), eff_ctx);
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

    /// Routes `input` across all `ticket_role` bundles in `context` using versioned optional
    /// matchers (`schemes`, `key_prefixes`, `hosts`) with explicit collision refusal and legacy
    /// default fallback so a healthy resolver is never masked by an unrelated broken one.
    pub fn route_ticket_sources_in(
        &self,
        context: &ContextId,
        input: &str,
    ) -> Result<Vec<Arc<dyn DynTicketSource>>, String> {
        let all = self.ticket_sources_in(context);
        let mut exact = Vec::new();
        let mut legacy = Vec::new();
        for src in all {
            match src
                .ticket_matchers()
                .map(|m| m.matches_input(src.kind(), input))
            {
                Some(TicketMatch::Exact) => exact.push(src),
                Some(TicketMatch::LegacyDefault) | None => legacy.push(src),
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
        Ok(legacy)
    }
}
