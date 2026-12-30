//! Context propagation (`X-Sw-Context` and `X-Sw-All-Contexts`) for `sw-client-core`.

use std::sync::atomic::Ordering;

use crate::core::Inner;
use crate::error::{CoreError, Result};
use crate::http::{ALL_CONTEXTS_HEADER, CONTEXT_HEADER};
use crate::views::Target;

/// Views that `swd` allows the human socket owner to query across all contexts.
pub fn is_all_contexts_view(name: &str) -> bool {
    matches!(
        name,
        "machines" | "machine-summary" | "endpoints" | "issues"
    )
}

/// Validates a Context identifier using `sw-ident`'s canonical [`sw_ident::ContextId`] grammar
/// (`[a-z0-9]([a-z0-9-]*[a-z0-9])?`, 1 to 63 ASCII bytes).
pub fn valid_context_id(raw: &str) -> bool {
    raw.parse::<sw_ident::ContextId>().is_ok()
}

/// Former permissive client grammar (`[a-z0-9][a-z0-9_-]{0,63}`), used only to emit a warning
/// when rejecting values the daemon already refuses.
fn legacy_permissive_context_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn parse_context_value(raw: Option<&str>) -> Result<Option<String>> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = trimmed.parse::<sw_ident::ContextId>().map_err(|err| {
        if legacy_permissive_context_id(trimmed) {
            tracing::warn!(
                context = %trimmed,
                error = %err,
                "context id matches legacy client grammar [a-z0-9][a-z0-9_-]{{0,63}} but is rejected by sw-ident ContextId"
            );
        }
        CoreError::Invalid {
            detail: format!("invalid context {trimmed:?}: {err}"),
        }
    })?;
    if parsed.is_default() {
        Ok(None)
    } else {
        Ok(Some(parsed.as_str().to_owned()))
    }
}

impl Inner {
    /// Sets the active Context sent as `X-Sw-Context` on subsequent requests.
    /// Passing `None`, `""`, or `"default"` selects the default Context.
    pub fn set_context(&self, context: Option<&str>) -> Result<()> {
        let normalized = parse_context_value(context)?;
        *self.context.write().unwrap_or_else(|e| e.into_inner()) = normalized;
        Ok(())
    }

    /// Returns the currently configured non-default Context, if any.
    pub fn active_context(&self) -> Option<String> {
        self.context
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Enables or disables cross-context overview reads (`X-Sw-All-Contexts: 1`) for supported
    /// Views (`machines`, `machine-summary`, `endpoints`, `issues`) and their event streams.
    pub fn set_all_contexts(&self, enabled: bool) {
        self.all_contexts.store(enabled, Ordering::SeqCst);
    }

    /// Whether cross-context overview reads are enabled.
    pub fn all_contexts(&self) -> bool {
        self.all_contexts.load(Ordering::SeqCst)
    }

    /// Resolves an explicit per-call context override (such as `submit_in_context`), falling back
    /// to [`Inner::active_context`] only when `override_ctx` is absent or empty. Passing
    /// `Some("default")` explicitly targets the default context rather than falling back.
    pub(crate) fn effective_context(&self, override_ctx: Option<&str>) -> Result<Option<String>> {
        match override_ctx.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => parse_context_value(Some(raw)),
            None => Ok(self.active_context()),
        }
    }

    /// Builds `X-Sw-Context` headers for non-overview requests (Intents, Operations, Preview).
    pub(crate) fn context_headers(&self) -> Vec<(&'static str, String)> {
        self.active_context()
            .map(|ctx| vec![(CONTEXT_HEADER, ctx)])
            .unwrap_or_default()
    }

    /// Builds context headers for a View read, avoiding conflicts with explicit query arguments.
    pub(crate) fn view_headers(
        &self,
        name: &str,
        arguments: &[(String, String)],
    ) -> Vec<(&'static str, String)> {
        let has_explicit_ctx = arguments.iter().any(|(k, _)| k == "context");
        let has_explicit_all = arguments.iter().any(|(k, _)| k == "all_contexts");
        if has_explicit_ctx || has_explicit_all {
            return Vec::new();
        }
        if self.all_contexts() && is_all_contexts_view(name) {
            return vec![(ALL_CONTEXTS_HEADER, "1".to_string())];
        }
        self.context_headers()
    }

    /// Suffix for View cache keys so different contexts and all-contexts reads never share pages.
    pub(crate) fn view_cache_suffix(
        &self,
        name: &str,
        arguments: &[(String, String)],
    ) -> Option<String> {
        let headers = self.view_headers(name, arguments);
        let (header, value) = headers.first()?;
        if *header == ALL_CONTEXTS_HEADER {
            Some("::all_contexts".to_string())
        } else {
            Some(format!("::context={value}"))
        }
    }

    /// Builds context headers for `/v1/events` or `/v1/operations/{id}/events` streams.
    pub(crate) fn stream_headers(&self, target: &Target) -> Vec<(&'static str, String)> {
        match target {
            Target::View(name) if self.all_contexts() && is_all_contexts_view(name) => {
                vec![(ALL_CONTEXTS_HEADER, "1".to_string())]
            }
            Target::View(_) | Target::Operation(_) => self.context_headers(),
        }
    }
}
