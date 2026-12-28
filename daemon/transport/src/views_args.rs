//! Strict View query argument validation shared by HTTP `GET /v1/views/{name}`,
//! MCP `resources/read`, MCP `view.read`, and ACP View reads.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use sw_core::Daemon;
use sw_kernel::{Budget, Code, Reason, Refusal, ViewPage};

use crate::errors;
use crate::export::{self, Format};
use crate::views::Query;

/// The export View: one row, the tree's journal written in the format asked.
pub(crate) async fn export_page(daemon: &Daemon, query: &Query) -> Result<ViewPage, Refusal> {
    let operation = query.operation.ok_or_else(|| {
        Refusal::new(
            Code::Failed,
            sw_kernel::reason::SW_OPERATION_UNKNOWN,
            "the export View takes operation=<op_ID> and format=atif or otlp-json",
        )
    })?;
    crate::context::require_operation_visible(daemon, operation, &query.context).await?;
    let format = Format::parse(
        query
            .arguments
            .get("format")
            .map_or(sw_kernel::export::FORMAT_ATIF, String::as_str),
    )?;
    let tree = daemon
        .export(operation)
        .await
        .map_err(|e| errors::refusal_of(&e))?;
    let bytes = query.budget.bytes.unwrap_or(1 << 20).min(1 << 20);
    let row = export::row(&tree, format, bytes)?;
    let fold = sw_digest::digest::<sw_digest::Fold>(
        &json!({"view": "export", "fold": "kernel.v1", "revision": format.revision()}).to_string(),
    )
    .map_err(|e| Refusal::new(Code::Failed, Reason::new("SW_DAEMON_ERROR"), e.to_string()))?;
    let cursor = tree
        .entries
        .iter()
        .map(|e| e.seq)
        .max()
        .map(|seq| sw_kernel::Cursor {
            authority: tree.daemon,
            epoch: daemon.info().epoch,
            seq,
        })
        .unwrap_or(crate::stream::now(daemon).await);
    Ok(ViewPage {
        view: "export".into(),
        fold,
        cursor,
        budget: Budget {
            rows: None,
            bytes: Some(bytes),
        },
        rows: vec![row],
        coverage: vec![sw_kernel::Coverage {
            source: tree.daemon.to_string(),
            status: sw_kernel::CoverageStatus::Checked,
            freshness: sw_kernel::Freshness::Current,
            complete: true,
            observed_at: None,
            received_at: None,
            detail: None,
        }],
        omissions: sw_kernel::Omissions::default(),
        skipped: Vec::new(),
        scope: None,
        current: None,
        contradictions: Vec::new(),
        evidence: Vec::new(),
        arguments: Some(json!({"operation": operation.to_string(), "format": format.name()})),
    })
}

/// Query arguments accepted by every View for pagination, budgeting, caching, and freshness.
const COMMON_META_ARGS: &[&str] = &[
    "cursor",
    "rows",
    "bytes",
    "offset",
    "context",
    "_context",
    "all_contexts",
    "freshness",
    "max_age",
    "wait",
    "cached",
    "refresh",
];

/// Standard row-filter keys accepted by generic/bundle-registered keyed-latest folded Views.
const DEFAULT_FOLDED_ARGS: &[&str] = &[
    "key",
    "id",
    "name",
    "subject",
    "machine",
    "state",
    "status",
    "active_only",
];

/// Documented View-specific query arguments accepted beyond [`COMMON_META_ARGS`] and any
/// arguments dynamically declared by `daemon.view_arguments()`.
fn view_specific_args(view: &str) -> &'static [&'static str] {
    match view {
        "daemon" | "decisions" | "generations" | "ownership" | "modules" | "compute-brief" => &[],
        "issues" => &["severity", "category", "host", "machine"],
        "client_devices" => &["active_only"],
        "operation" | "resume" => &["operation"],
        "operations" => &["order", "after_seq", "before_seq", "states", "limit"],
        "export" => &["operation", "format"],
        "evidence" => &["ref", "selector", "destination", "cached"],
        "registry" => &["terms", "domain", "target", "capability", "callable"],
        "notifications" => &["order"],
        "facts" | "diagnosis" => &["subject", "machine", "target", "repo", "fields", "profile"],
        "claims-walk" | "machine-summary" | "work" => &[
            "walk",
            "root",
            "subject",
            "depth",
            "reverse",
            "types",
            "type",
            "max_bytes",
            "max_rows",
        ],
        "readiness" => &["subject", "key", "machine", "name", "id", "status", "state"],
        "machines" => &[
            "key",
            "machine",
            "name",
            "id",
            "subject",
            "provider",
            "state",
            "status",
            "host",
            "active_only",
        ],
        "providers" => &[
            "key",
            "instance",
            "name",
            "id",
            "kind",
            "provider",
            "state",
            "status",
            "residency",
            "region",
            "active_only",
        ],
        "placements" => &[
            "key",
            "instance",
            "provider",
            "machine",
            "state",
            "status",
            "active_only",
        ],
        "pool" => &[
            "key",
            "pool",
            "name",
            "machine",
            "provider",
            "state",
            "status",
            "active_only",
        ],
        "endpoints" => &[
            "key",
            "machine",
            "name",
            "host",
            "port",
            "state",
            "status",
            "active_only",
        ],
        "shares" => &[
            "key",
            "id",
            "machine",
            "host",
            "state",
            "status",
            "active_only",
        ],
        "grants" => &[
            "key",
            "id",
            "share",
            "subject",
            "state",
            "status",
            "active_only",
        ],
        "personas" => &["key", "id", "name", "state", "status", "active_only"],
        "access" => &[
            "key",
            "id",
            "kind",
            "principal",
            "machine",
            "destination",
            "state",
            "status",
            "active_only",
        ],
        "accounts" => &[
            "key",
            "name",
            "service",
            "account",
            "state",
            "status",
            "active_only",
        ],
        "aws" => &[
            "key",
            "profile",
            "account",
            "state",
            "status",
            "active_only",
        ],
        "vpn" | "vpn-profiles" => &["key", "name", "profile", "state", "status", "active_only"],
        "conditions" => &[
            "key",
            "subject",
            "machine",
            "kind",
            "type",
            "status",
            "state",
            "active_only",
        ],
        "claims" => &[
            "key",
            "id",
            "subject",
            "resource",
            "type",
            "claim_type",
            "predicate",
            "object",
            "principal",
            "state",
            "status",
            "active_only",
        ],
        "plans" => &[
            "key",
            "id",
            "subject",
            "machine",
            "state",
            "status",
            "active_only",
        ],
        "workspaces" => &[
            "key",
            "id",
            "machine",
            "name",
            "path",
            "state",
            "status",
            "active_only",
        ],
        "contexts" => &["key", "name", "active", "active_only"],
        "updates" => &[
            "key",
            "id",
            "kind",
            "client",
            "state",
            "status",
            "active_only",
        ],
        "pipelines" => &[
            "key",
            "id",
            "project",
            "ref",
            "branch",
            "status",
            "state",
            "active_only",
        ],
        "mirrors" => &["key", "name", "repo", "state", "status", "active_only"],
        "peers" => &[
            "key",
            "id",
            "name",
            "host",
            "state",
            "status",
            "active_only",
        ],
        "secrets_providers" => &[
            "key",
            "id",
            "name",
            "kind",
            "state",
            "status",
            "active_only",
        ],
        "secrets_bindings" => &[
            "key",
            "id",
            "name",
            "provider",
            "state",
            "status",
            "active_only",
        ],
        "build-plan" | "build-record" => &[
            "key",
            "id",
            "machine",
            "subject",
            "state",
            "status",
            "active_only",
        ],
        _ => DEFAULT_FOLDED_ARGS,
    }
}

pub(crate) fn parse_refresh_flag(raw: &str) -> Result<bool, Refusal> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(Refusal::new(
            Code::Failed,
            crate::extract::reason::SW_REQUEST_QUERY,
            format!("refresh {raw:?} must be true or false"),
        )),
    }
}

/// Validates that every query argument in `arguments` is accepted by `view_name`.
///
/// Unknown View names are left untouched here so the kernel returns `SW_VIEW_UNKNOWN` (404)
/// with nearest-name suggestions. Unknown query parameters on a known View are rejected with
/// `SW_REQUEST_QUERY` (400) naming the rejected parameter(s) and listing valid ones.
pub async fn validate_query_arguments(
    daemon: &Daemon,
    view_name: &str,
    arguments: &BTreeMap<String, String>,
) -> Result<(), Refusal> {
    if arguments.is_empty() {
        return Ok(());
    }
    // Fast path: when every query key is already allowed by COMMON_META_ARGS or the static
    // per-view allow-list, skip the two driver round-trips to `daemon.views()` and
    // `daemon.view_arguments()`. Unknown View names still receive `SW_VIEW_UNKNOWN` (404) from
    // `catalogue_view`, and any unrecognized argument falls through to the dynamic check below.
    let static_specific = view_specific_args(view_name);
    if arguments
        .keys()
        .all(|k| COMMON_META_ARGS.contains(&k.as_str()) || static_specific.contains(&k.as_str()))
        && arguments
            .get("refresh")
            .is_none_or(|raw| parse_refresh_flag(raw).is_ok())
        && arguments
            .get("all_contexts")
            .is_none_or(|raw| crate::context::parse_all_contexts_flag(raw).is_ok())
    {
        return Ok(());
    }
    let is_known = matches!(
        view_name,
        "daemon" | "issues" | "export" | "evidence" | "client_devices"
    ) || daemon
        .views()
        .await
        .is_ok_and(|views| views.iter().any(|v| v == view_name));
    if !is_known {
        return Ok(());
    }
    let mut allowed: BTreeSet<String> = COMMON_META_ARGS
        .iter()
        .chain(static_specific.iter())
        .map(|s| (*s).to_owned())
        .collect();
    if let Ok(declared) = daemon.view_arguments().await {
        for (name, args) in declared {
            if name == view_name {
                for arg in args {
                    allowed.insert(arg.name);
                }
            }
        }
    }
    let unknown: Vec<&str> = arguments
        .keys()
        .filter(|k| !allowed.contains(k.as_str()))
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        let valid: Vec<&str> = allowed.iter().map(String::as_str).collect();
        return Err(Refusal::new(
            Code::Failed,
            crate::extract::reason::SW_REQUEST_QUERY,
            format!(
                "unknown query argument{} for the {view_name} View: {}",
                if unknown.len() == 1 { "" } else { "s" },
                unknown.join(", "),
            ),
        )
        .with_hint(format!(
            "Valid query arguments for the {view_name} View: {}.",
            valid.join(", "),
        )));
    }
    if let Some(raw_refresh) = arguments.get("refresh") {
        let _ = parse_refresh_flag(raw_refresh)?;
    }
    Ok(())
}

/// Parses a `GetViewQuery` cursor into its starting row offset (`cursor+offset` continuation
/// resumes at `offset`; a plain cursor reads from 0).
pub(crate) fn parse_cursor_offset(cursor: Option<&sw_contract::Cursor>) -> Result<usize, Refusal> {
    let Some(cursor) = cursor else {
        return Ok(0);
    };
    let text = cursor.to_string();
    match text.parse::<sw_kernel::Continuation>() {
        Ok(continuation) => Ok(continuation.offset),
        Err(_) if text.parse::<sw_kernel::Cursor>().is_ok() => Ok(0),
        Err(e) => Err(Refusal::new(
            Code::Failed,
            sw_kernel::Reason::new("SW_REQUEST_CURSOR"),
            format!(
                "{e}: a View reads on from the omissions' continuation of the page before, cursor+offset"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::view_specific_args;

    #[test]
    fn claims_view_allows_resource_and_type_filters() {
        let allowed = view_specific_args("claims");
        assert!(allowed.contains(&"resource"));
        assert!(allowed.contains(&"type"));
        assert!(allowed.contains(&"subject"));
        assert!(!allowed.contains(&"bogus"));
    }
}
