//! Paginated, Context-scoped `modules` View projection (`P3`, `I4`).
//!
//! Reads only the caller's Context slice from `Modules` (`O(log N + k)` via `BTreeMap::range`),
//! looks up Context-scoped `in_flight` Operations from `Core::retention.live_by_bundle` (`O(log N)`
//! per page row, zero scan of retained settled history), distinguishes host-global (`context = None`)
//! vs Context-scoped (`context = Some(ctx)`, including `Some(default)`) failures, preserves `failed`
//! rows when `m.last == None`, and keeps every emitted row aligned with `ModuleRow`.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use sw_digest::Digest;

use crate::bundle::{BundleFailure, Loaded, Module, ModuleAt, Modules, Offered, VIEW, withheld};
use crate::context::ContextId;
use crate::error::{Code, Refusal};
use crate::fold::{Continuation, Coverage, CoverageStatus, Freshness, Omissions, ViewPage};
use crate::id::OperationId;
use crate::kernel::{Core, ViewRequest};
use crate::operation::Operation;
use crate::principal::{CapabilityName, Principal};
use crate::reason;
use crate::registry::Registry;
use crate::retention::RetentionState;

impl Modules {
    pub(crate) fn current_in(
        &self,
        context: &ContextId,
        capability: &CapabilityName,
    ) -> Option<std::sync::Arc<crate::registry::CapabilityDecl>> {
        self.provider_in(context, capability)
            .and_then(|(_, _, l)| l.decls.get(capability).cloned())
    }

    pub(crate) fn current(
        &self,
        capability: &CapabilityName,
    ) -> Option<std::sync::Arc<crate::registry::CapabilityDecl>> {
        self.current_in(&ContextId::default(), capability)
            .or_else(|| {
                self.rows
                    .values()
                    .filter_map(|m| m.at.loaded())
                    .find_map(|l| l.decls.get(capability).cloned())
            })
    }

    pub(crate) fn digest_of(
        &self,
        context: &ContextId,
        capability: &CapabilityName,
        registry: &Registry,
    ) -> Option<Digest<sw_digest::Bundle>> {
        match self.provider_in(context, capability) {
            Some((_, _, l)) => Some(l.digest),
            None if registry.get(capability).is_some() => self.builtin.as_ref().map(|b| b.digest),
            None => None,
        }
    }

    pub(crate) fn withholding_in(
        &self,
        context: &ContextId,
        capability: &CapabilityName,
    ) -> Option<Refusal> {
        let (ctx, m, l) = self.provider_in(context, capability)?;
        let sfx = match (&m.at, m.reason.as_deref(), m.detail.as_deref()) {
            (ModuleAt::Failed(_), Some(r), Some(d)) => format!(" ({r}): {d}"),
            (ModuleAt::Failed(_), Some(r), None) => format!(" ({r})"),
            _ => String::new(),
        };
        withheld(
            &m.at,
            self.restarting.contains(&(ctx.clone(), l.id.clone())),
            capability.as_str(),
            &sfx,
        )
    }

    pub(crate) fn withheld_for(&self, intent: &crate::intent::Intent) -> Option<Refusal> {
        self.withholding_in(&intent.context, &intent.capability)
    }

    pub(crate) fn withholding(&self, capability: &CapabilityName) -> Option<Refusal> {
        self.withholding_in(&ContextId::default(), capability)
    }

    pub(crate) fn ready_in(
        &self,
        context: &ContextId,
        capability: &CapabilityName,
        registry: &Registry,
    ) -> bool {
        registry.get(capability).is_some()
            || self
                .provider_in(context, capability)
                .is_some_and(|(ctx, m, l)| {
                    matches!(m.at, ModuleAt::Ready(_))
                        && !self.restarting.contains(&(ctx.clone(), l.id.clone()))
                })
    }

    pub(crate) fn missing_for(
        &self,
        record: &Operation,
        registry: &Registry,
    ) -> Vec<CapabilityName> {
        let Some((_, _, loaded)) = self.provider_in(&record.context, &record.capability) else {
            return Vec::new();
        };
        loaded
            .requires
            .iter()
            .filter(|r| !self.ready_in(&record.context, r, registry))
            .cloned()
            .collect()
    }
}

pub(crate) fn untrack_live_bundle(
    retention: &mut RetentionState,
    id: OperationId,
    old: &Operation,
) {
    if !old.settled()
        && let Some(d) = old.pinned.bundle
        && let Some(set) = retention.live_by_bundle.get_mut(&(d, old.context.clone()))
    {
        set.remove(&id);
        if set.is_empty() {
            retention.live_by_bundle.remove(&(d, old.context.clone()));
        }
    }
}

pub(crate) fn live_ops_for_bundle(
    retention: &RetentionState,
    digest: &sw_digest::Digest<sw_digest::Bundle>,
    context: &ContextId,
) -> Vec<String> {
    retention
        .live_by_bundle
        .get(&(*digest, context.clone()))
        .map(|ids| ids.iter().map(ToString::to_string).collect())
        .unwrap_or_default()
}

pub(crate) fn retaining<'a>(
    records: impl Iterator<Item = &'a Operation>,
    digest: &sw_digest::Digest<sw_digest::Bundle>,
    names: &BTreeSet<&CapabilityName>,
) -> Vec<&'a Operation> {
    records
        .filter(|r| !r.settled() && r.pinned.bundle.as_ref() == Some(digest))
        .filter(|r| names.contains(&r.capability))
        .collect()
}

pub(crate) fn retained(reference: &str, held: &[&Operation]) -> Option<Refusal> {
    if held.is_empty() {
        return None;
    }
    let what = if held.len() == 1 {
        "an Operation in flight needs".to_owned()
    } else {
        format!("{} Operations in flight need", held.len())
    };
    let capabilities: BTreeSet<&str> = held.iter().map(|r| r.capability.as_str()).collect();
    let operations: Vec<String> = held.iter().map(|r| r.id.to_string()).collect();
    Some(
        Refusal::new(
            Code::Failed,
            reason::SW_MODULE_RETAINED,
            format!(
                "{reference} cannot go: {what} its handler for {} ({})",
                capabilities.into_iter().collect::<Vec<_>>().join(", "),
                operations.join(", ")
            ),
        )
        .with_hint(
            "Let them finish, or abandon them with the consequence they leave (kernel.operation.abandon.v1); then change the module.",
        ),
    )
}

const ZERO_DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

enum Entry<'a> {
    Lifecycle {
        ctx: &'a ContextId,
        id: &'a str,
        module: &'a Module,
    },
    Failure(&'a BundleFailure),
}

fn is_daemon_all_contexts(request: &ViewRequest) -> bool {
    request.context.is_default() && matches!(request.principal, None | Some(Principal::Daemon(_)))
}

/// Visibility rule for `modules` View rows:
/// - `row_ctx == None`: host-global boot/install failure (visible to all Contexts).
/// - `row_ctx == Some(ctx)`: Context-scoped row/failure (visible ONLY to callers in `ctx`,
///   including `Some(ContextId::default())` which is NOT visible to named Contexts; daemon
///   enumeration sees all Contexts).
fn visible_in_context(row_ctx: Option<&ContextId>, request: &ViewRequest) -> bool {
    if is_daemon_all_contexts(request) {
        return true;
    }
    match row_ctx {
        None => true,
        Some(ctx) => ctx == &request.context,
    }
}

/// Serves the `modules` View with O(log N + k) Context slicing, O(log N) Context-scoped
/// `in_flight` lookups from `retention.live_by_bundle`, and pre-expansion pagination.
pub(crate) fn page(core: &Core, request: &ViewRequest) -> Result<ViewPage, Refusal> {
    let fold: Digest<sw_digest::Fold> =
        sw_digest::digest(&json!({"view": VIEW, "builtin": true}).to_string())
            .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))?;
    let cur = crate::kernel::cursor(core);
    let all_contexts = is_daemon_all_contexts(request);
    let boot_failures: Vec<BundleFailure> = core
        .modules
        .source
        .as_ref()
        .map(|s| s.boot_failures_for_context((!all_contexts).then_some(&request.context)))
        .unwrap_or_default();

    // 1. Collect ONLY rows visible to this Context BEFORE pagination or JSON expansion.
    let mut visible: Vec<Entry<'_>> = Vec::new();
    let mut lifecycle_keys: BTreeSet<(String, ContextId)> = BTreeSet::new();
    if all_contexts {
        for (ctx, id, module) in core.modules.iter_rows() {
            let has_row = module.last.is_some() || matches!(module.at, ModuleAt::Failed(_));
            if !has_row {
                continue;
            }
            lifecycle_keys.insert((id.to_owned(), ctx.clone()));
            visible.push(Entry::Lifecycle { ctx, id, module });
        }
    } else {
        for (ctx, id, module) in core.modules.rows_for_context(&request.context) {
            let has_row = module.last.is_some() || matches!(module.at, ModuleAt::Failed(_));
            if !has_row {
                continue;
            }
            lifecycle_keys.insert((id.to_owned(), ctx.clone()));
            visible.push(Entry::Lifecycle { ctx, id, module });
        }
    }
    for failure in &boot_failures {
        if !visible_in_context(failure.context.as_ref(), request) {
            continue;
        }
        let already_in_lifecycle = match &failure.context {
            Some(ctx) => lifecycle_keys.contains(&(failure.bundle.clone(), ctx.clone())),
            None => lifecycle_keys.contains(&(failure.bundle.clone(), request.context.clone())),
        };
        if already_in_lifecycle {
            continue;
        }
        visible.push(Entry::Failure(failure));
    }

    // 2. Paginate offset + row limit BEFORE expanding JSON.
    let total = visible.len();
    let offset = request.offset.min(total);
    let max_rows = request.budget.rows.unwrap_or(usize::MAX);
    let window_end = offset.saturating_add(max_rows).min(total);
    let window = visible.get(offset..window_end).unwrap_or(&[]);

    let offered: Vec<Offered> = if window.iter().any(|e| {
        matches!(
            e,
            Entry::Lifecycle { module, .. } if module.last.is_none()
        )
    }) {
        core.modules
            .source
            .as_ref()
            .map(|s| s.offered())
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    // 3. Expand ONLY the paginated window while honoring byte budget.
    let max_bytes = request.budget.bytes.unwrap_or(usize::MAX);
    let mut rows = Vec::with_capacity(window.len());
    let mut used_bytes = 0usize;
    let mut kept = 0usize;
    for entry in window {
        let val = match entry {
            Entry::Lifecycle { ctx, id, module } => {
                format_lifecycle_row(core, ctx, id, module, &offered)
            }
            Entry::Failure(failure) => format_failure_row(failure),
        };
        let approx = sw_digest::canonical_len(&val.to_string()).unwrap_or(usize::MAX / 2);
        if !rows.is_empty() && used_bytes.saturating_add(approx) > max_bytes {
            break;
        }
        used_bytes = used_bytes.saturating_add(approx);
        rows.push(val);
        kept += 1;
    }

    let omitted_count = total.saturating_sub(offset.saturating_add(kept));
    let omissions = if omitted_count > 0 {
        Omissions {
            rows: omitted_count,
            bytes: 0,
            continuation: Some(Continuation {
                at: cur,
                offset: offset.saturating_add(kept),
            }),
            detail: None,
        }
    } else {
        Omissions::default()
    };

    Ok(ViewPage {
        view: VIEW.to_owned(),
        fold,
        cursor: cur,
        budget: request.budget,
        rows,
        coverage: vec![Coverage {
            source: format!("kernel:{}", core.daemon),
            status: CoverageStatus::Checked,
            freshness: Freshness::Current,
            complete: true,
            observed_at: None,
            received_at: None,
            detail: None,
        }],
        omissions,
        skipped: Vec::new(),
        scope: None,
        current: None,
        contradictions: Vec::new(),
        evidence: Vec::new(),
        arguments: None,
    })
}

fn format_lifecycle_row(
    core: &Core,
    ctx: &ContextId,
    id: &str,
    m: &Module,
    offered: &[Offered],
) -> Value {
    if let Some(last) = m.last.as_ref() {
        format_loaded_row(core, ctx, id, m, last)
    } else {
        let fallback_offer = offered.iter().find(|o| o.id == id);
        let version = fallback_offer
            .map(|o| o.version.as_str())
            .unwrap_or("unknown");
        let digest = m
            .attempted_digest
            .map(|d| d.to_string())
            .or_else(|| fallback_offer.map(|o| o.digest.to_string()))
            .unwrap_or_else(|| ZERO_DIGEST.to_owned());
        let mut row = json!({
            "bundle": id,
            "version": version,
            "digest": digest,
            "state": m.at.name(),
            "generation": m.generation,
            "registry": m.registry,
            "host": "subprocess",
            "capabilities": [],
            "requires": [],
            "operation": m.operation.to_string(),
            "changed_at": m.changed_at.to_string(),
        });
        if let Some(map) = row.as_object_mut() {
            for (name, value) in [
                ("previous", m.previous.map(|p| json!(p.to_string()))),
                (
                    "attempted_digest",
                    m.attempted_digest.map(|d| json!(d.to_string())),
                ),
                ("reason", m.reason.as_ref().map(|r| json!(r))),
                ("detail", m.detail.as_ref().map(|d| json!(d))),
                ("isolation", m.isolation.clone()),
                ("context", (!ctx.is_default()).then(|| json!(ctx.as_str()))),
            ] {
                if let Some(value) = value {
                    map.insert(name.into(), value);
                }
            }
        }
        row
    }
}

fn format_loaded_row(core: &Core, ctx: &ContextId, id: &str, m: &Module, last: &Loaded) -> Value {
    let modules: &Modules = &core.modules;
    let registry: &Registry = &core.registry;
    let capabilities: Vec<String> = last.decls.keys().map(ToString::to_string).collect();
    let in_flight = live_ops_for_bundle(&core.retention, &last.digest, ctx);
    let missing: Vec<String> = last
        .requires
        .iter()
        .filter(|r| !modules.is_capability_ready(r, registry))
        .map(ToString::to_string)
        .collect();
    let state = if modules.is_restarting(ctx, id) && matches!(m.at, ModuleAt::Ready(_)) {
        "starting"
    } else {
        m.at.name()
    };
    let mut row = json!({
        "bundle": id,
        "version": &last.version,
        "digest": last.digest.to_string(),
        "state": state,
        "generation": m.generation,
        "registry": m.registry,
        "host": last.host.as_str(),
        "capabilities": capabilities,
        "requires": last.requires.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "operation": m.operation.to_string(),
        "changed_at": m.changed_at.to_string(),
    });
    if let Some(map) = row.as_object_mut() {
        for (name, value) in [
            ("missing", (!missing.is_empty()).then(|| json!(missing))),
            (
                "in_flight",
                (!in_flight.is_empty()).then(|| json!(in_flight)),
            ),
            ("previous", m.previous.map(|p| json!(p.to_string()))),
            (
                "attempted_digest",
                m.attempted_digest.map(|d| json!(d.to_string())),
            ),
            ("reason", m.reason.as_ref().map(|r| json!(r))),
            ("detail", m.detail.as_ref().map(|d| json!(d))),
            ("isolation", m.isolation.clone()),
            ("context", (!ctx.is_default()).then(|| json!(ctx.as_str()))),
        ] {
            if let Some(value) = value {
                map.insert(name.into(), value);
            }
        }
    }
    row
}

fn format_failure_row(f: &BundleFailure) -> Value {
    let digest = f
        .attempted_digest
        .as_deref()
        .filter(|d| d.starts_with("sha256:"))
        .unwrap_or(ZERO_DIGEST);
    let mut row = json!({
        "bundle": f.bundle,
        "version": "unknown",
        "digest": digest,
        "state": "failed",
        "generation": 0,
        "registry": 0,
        "host": "subprocess",
        "capabilities": [],
        "requires": [],
        "changed_at": f.since.to_string(),
        "reason": f.reason.as_str(),
        "detail": f.detail,
        "since": f.since.to_string(),
        "attempts": f.attempts,
        "boot_failure": true,
    });
    if let Some(map) = row.as_object_mut() {
        for (name, value) in [
            (
                "context",
                f.context
                    .as_ref()
                    .filter(|c| !c.is_default())
                    .map(|c| json!(c.as_str())),
            ),
            (
                "attempted_digest",
                f.attempted_digest.as_ref().map(|d| json!(d)),
            ),
            (
                "running_digest",
                f.running_digest.as_ref().map(|d| json!(d)),
            ),
            (
                "input_revision",
                f.input_revision.as_ref().map(|r| json!(r)),
            ),
        ] {
            if let Some(value) = value {
                map.insert(name.into(), value);
            }
        }
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::Timestamp;

    #[test]
    fn context_visibility_enforces_tenant_opacity_for_default_and_named_contexts() {
        let ctx_a: ContextId = "ctx-a".parse().expect("ctx-a");
        let ctx_b: ContextId = "ctx-b".parse().expect("ctx-b");
        let caller: Principal = "user@host".parse().expect("caller");

        let req_a = ViewRequest {
            view: VIEW.into(),
            context: ctx_a.clone(),
            principal: Some(caller.clone()),
            ..ViewRequest::default()
        };
        let req_default = ViewRequest {
            view: VIEW.into(),
            context: ContextId::default(),
            principal: Some(caller),
            ..ViewRequest::default()
        };
        let req_daemon = ViewRequest {
            view: VIEW.into(),
            context: ContextId::default(),
            principal: None,
            ..ViewRequest::default()
        };

        // Host-global boot failure (None) is visible to all Contexts.
        assert!(visible_in_context(None, &req_a));
        assert!(visible_in_context(None, &req_default));
        // Default-Context failure (Some(default)) is visible ONLY to default & daemon, NOT ctx-a!
        assert!(visible_in_context(
            Some(&ContextId::default()),
            &req_default
        ));
        assert!(!visible_in_context(Some(&ContextId::default()), &req_a));
        assert!(visible_in_context(Some(&ContextId::default()), &req_daemon));
        // Named Context A failure is visible ONLY to ctx-a & daemon, NOT default or ctx-b!
        assert!(visible_in_context(Some(&ctx_a), &req_a));
        assert!(!visible_in_context(Some(&ctx_a), &req_default));
        assert!(!visible_in_context(Some(&ctx_b), &req_a));
        assert!(visible_in_context(Some(&ctx_b), &req_daemon));
    }

    #[test]
    fn format_failure_row_includes_required_module_row_fields_and_metadata() {
        let f = BundleFailure {
            bundle: "broken-pack".into(),
            context: Some("ctx-a".parse().expect("ctx")),
            attempted_digest: Some(ZERO_DIGEST.into()),
            running_digest: None,
            input_revision: Some("sha256:abc".into()),
            reason: crate::Reason::new("SW_EXTENSION_DIGEST"),
            detail: "executable sha256 mismatch".into(),
            since: Timestamp::UNIX_EPOCH,
            attempts: 2,
        };
        let row = format_failure_row(&f);
        assert_eq!(row["bundle"], "broken-pack");
        assert_eq!(row["version"], "unknown");
        assert_eq!(row["digest"], ZERO_DIGEST);
        assert_eq!(row["state"], "failed");
        assert_eq!(row["host"], "subprocess");
        assert_eq!(row["boot_failure"], true);
        assert_eq!(row["reason"], "SW_EXTENSION_DIGEST");
        assert_eq!(row["context"], "ctx-a");
        assert_eq!(row["attempts"], 2);
        assert!(row.get("operation").is_none());
    }
}
