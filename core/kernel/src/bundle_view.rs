//! Paginated, Context-scoped `modules` View projection (`P3`, `I4`).
//!
//! Builds the `in_flight` index once per page over unsettled Operations (eliminating the
//! `O(modules * operations)` rescan), filters by caller `ContextId` and paginates *before*
//! JSON expansion, preserves `failed` lifecycle rows even when `m.last == None`, and merges
//! scoped boot/inventory [`BundleFailure`] records without fabricating fake `OperationId`s.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use sw_digest::{Bundle as BundleKind, Digest};

use crate::bundle::{BundleFailure, Loaded, Module, ModuleAt, Modules, Offered, VIEW};
use crate::context::ContextId;
use crate::error::{Code, Refusal};
use crate::fold::{Continuation, Coverage, CoverageStatus, Freshness, Omissions, ViewPage};
use crate::kernel::{Core, ViewRequest};
use crate::operation::Operation;
use crate::principal::Principal;
use crate::reason;
use crate::registry::Registry;

const ZERO_DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

enum Entry<'a> {
    Lifecycle { id: &'a str, module: &'a Module },
    Failure(&'a BundleFailure),
}

fn is_daemon_all_contexts(request: &ViewRequest) -> bool {
    request.context.is_default() && matches!(request.principal, None | Some(Principal::Daemon(_)))
}

fn visible_in_context(row_ctx: Option<&ContextId>, request: &ViewRequest) -> bool {
    if is_daemon_all_contexts(request) {
        return true;
    }
    match row_ctx {
        None => true,
        Some(ctx) => ctx == &request.context,
    }
}

/// Serves the `modules` View with single-pass `in_flight` indexing, pre-expansion Context
/// filtering, and pre-expansion row pagination.
pub(crate) fn page(core: &Core, request: &ViewRequest) -> Result<ViewPage, Refusal> {
    let fold: Digest<sw_digest::Fold> =
        sw_digest::digest(&json!({"view": VIEW, "builtin": true}).to_string())
            .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))?;
    let cur = crate::kernel::cursor(core);
    let boot_failures: Vec<BundleFailure> = core
        .modules
        .source
        .as_ref()
        .map(|s| s.boot_failures())
        .unwrap_or_default();

    // 1. Filter by Context and lifecycle visibility BEFORE any JSON expansion or op scan.
    let mut visible: Vec<Entry<'_>> = Vec::new();
    let mut lifecycle_keys: BTreeSet<(String, Option<ContextId>)> = BTreeSet::new();
    for (id, module) in core.modules.iter_rows() {
        let has_row = module.last.is_some() || matches!(module.at, ModuleAt::Failed(_));
        if !has_row || !visible_in_context(module.context.as_ref(), request) {
            continue;
        }
        lifecycle_keys.insert((id.to_owned(), module.context.clone()));
        visible.push(Entry::Lifecycle { id, module });
    }
    for failure in &boot_failures {
        if !visible_in_context(failure.context.as_ref(), request) {
            continue;
        }
        if lifecycle_keys.contains(&(failure.bundle.clone(), failure.context.clone()))
            || (failure.context.is_none()
                && lifecycle_keys.iter().any(|(b, _)| b == &failure.bundle))
        {
            continue;
        }
        visible.push(Entry::Failure(failure));
    }

    // 2. Paginate offset + row limit BEFORE expanding JSON or scanning in-flight Operations.
    let total = visible.len();
    let offset = request.offset.min(total);
    let max_rows = request.budget.rows.unwrap_or(usize::MAX);
    let window_end = offset.saturating_add(max_rows).min(total);
    let window = visible.get(offset..window_end).unwrap_or(&[]);

    // 3. Single-pass `in_flight` index covering ONLY digests present in this page window.
    let window_digests: BTreeSet<Digest<BundleKind>> = window
        .iter()
        .filter_map(|e| match e {
            Entry::Lifecycle { module, .. } => module.last.as_ref().map(|l| l.digest),
            Entry::Failure(_) => None,
        })
        .collect();
    let in_flight = build_in_flight_index(core.records.values(), &window_digests);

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

    // 4. Expand ONLY the paginated window while honoring byte budget.
    let max_bytes = request.budget.bytes.unwrap_or(usize::MAX);
    let mut rows = Vec::with_capacity(window.len());
    let mut used_bytes = 0usize;
    let mut kept = 0usize;
    for entry in window {
        let val = match entry {
            Entry::Lifecycle { id, module } => format_lifecycle_row(
                &core.modules,
                &core.registry,
                id,
                module,
                &in_flight,
                &offered,
            ),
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

fn build_in_flight_index<'a>(
    records: impl Iterator<Item = &'a Operation>,
    wanted: &BTreeSet<Digest<BundleKind>>,
) -> BTreeMap<Digest<BundleKind>, Vec<String>> {
    let mut index: BTreeMap<Digest<BundleKind>, Vec<String>> = BTreeMap::new();
    if wanted.is_empty() {
        return index;
    }
    for r in records {
        if r.settled() {
            continue;
        }
        if let Some(digest) = r.pinned.bundle
            && wanted.contains(&digest)
        {
            index.entry(digest).or_default().push(r.id.to_string());
        }
    }
    index
}

fn format_lifecycle_row(
    modules: &Modules,
    registry: &Registry,
    id: &str,
    m: &Module,
    in_flight_map: &BTreeMap<Digest<BundleKind>, Vec<String>>,
    offered: &[Offered],
) -> Value {
    if let Some(last) = m.last.as_ref() {
        format_loaded_row(modules, registry, id, m, last, in_flight_map)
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
                ("context", m.context.as_ref().map(|c| json!(c.as_str()))),
            ] {
                if let Some(value) = value {
                    map.insert(name.into(), value);
                }
            }
        }
        row
    }
}

fn format_loaded_row(
    modules: &Modules,
    registry: &Registry,
    id: &str,
    m: &Module,
    last: &Loaded,
    in_flight_map: &BTreeMap<Digest<BundleKind>, Vec<String>>,
) -> Value {
    let capabilities: Vec<String> = last.decls.keys().map(ToString::to_string).collect();
    let in_flight = in_flight_map.get(&last.digest);
    let missing: Vec<String> = last
        .requires
        .iter()
        .filter(|r| !modules.is_capability_ready(r, registry))
        .map(ToString::to_string)
        .collect();
    let state = if modules.is_restarting(id) && matches!(m.at, ModuleAt::Ready(_)) {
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
                in_flight.filter(|v| !v.is_empty()).map(|v| json!(v)),
            ),
            ("previous", m.previous.map(|p| json!(p.to_string()))),
            (
                "attempted_digest",
                m.attempted_digest.map(|d| json!(d.to_string())),
            ),
            ("reason", m.reason.as_ref().map(|r| json!(r))),
            ("detail", m.detail.as_ref().map(|d| json!(d))),
            ("isolation", m.isolation.clone()),
            ("context", m.context.as_ref().map(|c| json!(c.as_str()))),
        ] {
            if let Some(value) = value {
                map.insert(name.into(), value);
            }
        }
    }
    row
}

fn format_failure_row(f: &BundleFailure) -> Value {
    let mut row = json!({
        "bundle": f.bundle,
        "state": "failed",
        "reason": f.reason.as_str(),
        "detail": f.detail,
        "since": f.since.to_string(),
        "attempts": f.attempts,
        "boot_failure": true,
    });
    if let Some(map) = row.as_object_mut() {
        for (name, value) in [
            ("context", f.context.as_ref().map(|c| json!(c.as_str()))),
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
    fn context_visibility_enforces_tenant_opacity_for_callers_and_allows_daemon_enumeration() {
        let ctx_a: ContextId = "ctx-a".parse().expect("ctx-a");
        let ctx_b: ContextId = "ctx-b".parse().expect("ctx-b");
        let caller: Principal = "user@host".parse().expect("caller");

        let req_a = ViewRequest {
            view: VIEW.into(),
            principal: Some(caller.clone()),
            context: ctx_a.clone(),
            ..ViewRequest::default()
        };
        assert!(visible_in_context(None, &req_a));
        assert!(visible_in_context(Some(&ctx_a), &req_a));
        assert!(
            !visible_in_context(Some(&ctx_b), &req_a),
            "Context A must never see Context B module rows"
        );

        let daemon_req = ViewRequest {
            view: VIEW.into(),
            principal: None,
            context: ContextId::default(),
            ..ViewRequest::default()
        };
        assert!(visible_in_context(Some(&ctx_a), &daemon_req));
        assert!(visible_in_context(Some(&ctx_b), &daemon_req));
    }

    #[test]
    fn failure_row_does_not_fabricate_fake_operation_id() {
        let row = format_failure_row(&BundleFailure {
            bundle: "broken-pack".into(),
            context: Some("ctx-b".parse().expect("ctx")),
            reason: reason::SW_MODULE_FAILED,
            detail: "bad json".into(),
            since: Timestamp::UNIX_EPOCH,
            attempts: 1,
            attempted_digest: None,
            running_digest: None,
            input_revision: Some("sha256:abc".into()),
        });
        assert_eq!(row["bundle"], json!("broken-pack"));
        assert_eq!(row["state"], json!("failed"));
        assert_eq!(row["boot_failure"], json!(true));
        assert_eq!(row["context"], json!("ctx-b"));
        assert!(row.get("operation").is_none());
    }
}
