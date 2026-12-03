//! Reading a View for a caller, which `GET /v1/views/{name}` and the MCP export's
//! `resources/read` share: who reads, under which delegation, the kernel's Views and the
//! export View's adapters, and the read recorded on a delegated run's grant.
//!
//! A run reads under the grant the `Sw-Delegation` header names: the transport admits it
//! only for the person the grant acts for, checks that the grant holds, reads as the run,
//! and records what the run was answered on the grant, the View, the digest of the read's
//! arguments, the bytes and the cursor, so an export counts what the run read.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use sw_core::Daemon;
use sw_kernel::delegation::{Acting, Read};
use sw_kernel::{
    Budget, Code, ContextId, DecisionId, Delegation, OperationId, Principal, Reason, Refusal,
    ViewPage, ViewRequest,
};

use crate::errors;
use crate::export::{self, Format};
use crate::guard::Caller;

/// Query arguments accepted by every View for pagination, budgeting, caching, and freshness.
const COMMON_META_ARGS: &[&str] = &[
    "cursor",
    "rows",
    "bytes",
    "offset",
    "context",
    "_context",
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
        "operation" | "resume" => &["operation"],
        "operations" => &["after_seq", "states", "limit"],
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

fn parse_refresh_flag(raw: &str) -> Result<bool, Refusal> {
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
    let is_known = matches!(view_name, "daemon" | "export" | "evidence")
        || daemon
            .views()
            .await
            .is_ok_and(|views| views.iter().any(|v| v == view_name));
    if !is_known {
        return Ok(());
    }
    let mut allowed: BTreeSet<String> = COMMON_META_ARGS
        .iter()
        .chain(view_specific_args(view_name).iter())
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

/// Who reads: the socket's person, or the run whose grant the delegation header names.
#[derive(Debug, Clone, PartialEq)]
pub struct Reader {
    pub principal: Principal,
    pub delegation: Option<Delegation>,
}

/// When `daemon`'s heartbeat last ran: its recurring Operation's newest result, none while
/// it runs none.
pub async fn heartbeat_at(daemon: &Daemon) -> Option<jiff::Timestamp> {
    let key = sw_kernel::IntentKey::new("heartbeat").ok()?;
    let id = daemon
        .by_key(
            sw_kernel::Scope::root(Principal::Daemon(daemon.info().id)),
            key,
        )
        .await
        .ok()??;
    let read = daemon.operation(id).await.ok()??;
    let seq = read.record.result_seq?;
    read.journal.iter().find(|e| e.seq == seq).map(|e| e.at)
}

/// The reader a request names: the peer's person, or, with a delegation header, the run
/// its grant delegated to, which must act for the peer and hold now.
pub async fn reader(
    daemon: &Daemon,
    caller: &Caller,
    delegation: Option<&str>,
) -> Result<Reader, Refusal> {
    let Some(granted_by) = delegation.map(str::trim).filter(|d| !d.is_empty()) else {
        return Ok(Reader {
            principal: caller.principal.clone(),
            delegation: None,
        });
    };
    let decision: DecisionId = granted_by.parse().map_err(|e| {
        Refusal::new(
            Code::Failed,
            Reason::new("SW_REQUEST_DELEGATION"),
            format!("the delegation header names a grant's Decision, dec_…: {e}"),
        )
    })?;
    let grant = daemon
        .grant(decision)
        .await
        .map_err(|e| errors::refusal_of(&e))?;
    if grant.delegation.for_person != caller.principal {
        return Err(Refusal::new(
            Code::DecisionDenied,
            Reason::new("SW_REQUEST_PRINCIPAL"),
            format!(
                "{} acts for {}, and the caller is {}",
                grant.run, grant.delegation.for_person, caller.principal
            ),
        ));
    }
    daemon
        .check_delegation(grant.run.clone(), grant.delegation.clone(), Acting::Reading)
        .await
        .map_err(|e| errors::refusal_of(&e))?;
    Ok(Reader {
        principal: grant.run,
        delegation: Some(grant.delegation),
    })
}

/// Extracts View query arguments from the generated `GetViewQuery` parameters,
/// including extra view-specific query parameters forwarded verbatim just like MCP
/// `resources/read` URI queries.
pub fn query_arguments(query: &crate::routes::GetViewQuery) -> BTreeMap<String, String> {
    let mut args = query.extra.clone();
    let capability = query
        .capability
        .as_ref()
        .and_then(|c| serde_json::to_value(c).ok())
        .and_then(|v| v.as_str().map(str::to_owned));
    for (k, v) in [
        ("subject", query.subject.clone()),
        ("ref", query.r#ref.clone()),
        ("selector", query.selector.clone()),
        ("terms", query.terms.clone()),
        ("domain", query.domain.clone()),
        ("target", query.target.clone()),
        ("capability", capability),
        ("format", query.format.clone()),
        ("freshness", query.freshness.clone()),
        ("active_only", query.active_only.map(|v| v.to_string())),
        (
            "max_age",
            query
                .max_age
                .filter(|&secs| secs >= 0)
                .map(|secs| secs.to_string()),
        ),
        (
            "wait",
            query
                .wait
                .filter(|&secs| secs >= 0)
                .map(|secs| secs.to_string()),
        ),
    ] {
        if let Some(value) = v {
            args.insert(k.to_owned(), value);
        }
    }
    args
}

/// One View read: its name, the Operation it names, its arguments, its budget, the row
/// it reads on from, and the Context it is scoped to.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Query {
    pub name: String,
    pub operation: Option<OperationId>,
    pub arguments: BTreeMap<String, String>,
    pub budget: Budget,
    pub offset: usize,
    pub context: ContextId,
}

/// The digest of what a read asked, which its record on the grant names.
fn arguments_digest(query: &Query) -> Result<sw_digest::Digest<sw_digest::Payload>, Refusal> {
    let mut asked = json!({
        "view": query.name,
        "operation": query.operation.map(|o| o.to_string()),
        "arguments": query.arguments,
        "offset": query.offset,
    });
    if !query.context.is_default()
        && let Some(obj) = asked.as_object_mut()
    {
        obj.insert("context".into(), json!(query.context.as_str()));
    }
    sw_digest::digest::<sw_digest::Payload>(&asked.to_string())
        .map_err(|e| Refusal::new(Code::Failed, Reason::new("SW_DAEMON_ERROR"), e.to_string()))
}

/// Hides inventory rows explicitly tagged with a Context other than `context` so
/// cross-context machines/endpoints never leak across Context boundaries, while
/// keeping legacy untagged (`context: null`) rows visible.
fn filter_rows_for_context(rows: &mut Vec<Value>, context: &ContextId) {
    let want = context.as_str();
    rows.retain(|row| {
        let row_ctx = row
            .pointer("/current/context")
            .or_else(|| row.get("context"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match row_ctx {
            None => true,
            Some(ctx) => ctx == want,
        }
    });
}

/// The export View: one row, the tree's journal written in the format asked.
async fn export_page(daemon: &Daemon, query: &Query) -> Result<ViewPage, Refusal> {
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

/// Reads one View for `reader` and records the read on its grant when it is a run's. The
/// answer is the View as the contract writes it, the `readiness` View brought to the moment
/// of the read by `live` when the composition gives one.
pub async fn read(
    daemon: &Daemon,
    reader: &Reader,
    query: Query,
    live: Option<&dyn crate::server::Readiness>,
) -> Result<Value, Refusal> {
    validate_query_arguments(daemon, &query.name, &query.arguments).await?;
    let page = if query.name == "export" {
        export_page(daemon, &query).await?
    } else {
        let mut arguments = query.arguments.clone();
        let refresh_now = arguments
            .remove("refresh")
            .map(|raw| parse_refresh_flag(&raw))
            .transpose()?
            .unwrap_or(false);
        let request = ViewRequest {
            view: query.name.clone(),
            operation: query.operation,
            budget: query.budget,
            offset: query.offset,
            principal: Some(reader.principal.clone()),
            delegation: reader.delegation.clone(),
            arguments,
            context: query.context.clone(),
        };
        let requested_max_age = if refresh_now {
            Some(0)
        } else {
            request
                .max_age_seconds()
                .or_else(|| (request.freshness() == Some("current")).then_some(0))
        };
        if let Some(max_age_secs) = requested_max_age
            && reader.delegation.is_none()
        {
            let wait_secs = request.wait_seconds().unwrap_or(5);
            let _ = daemon
                .refresh_view_if_stale(
                    &query.name,
                    max_age_secs,
                    wait_secs,
                    reader.principal.clone(),
                )
                .await;
        }
        let mut page = daemon
            .catalogue_view(request)
            .await
            .map_err(|e| errors::refusal_of(&e))?;
        if query.name == "readiness" {
            crate::mapping::readiness(
                &mut page,
                query.arguments.get("subject").map(String::as_str),
                live,
                daemon.now(),
            );
        }
        if query.name == "peers" {
            crate::mapping::peers(&mut page);
        }
        if matches!(
            query.name.as_str(),
            "machines" | "machine-summary" | "endpoints"
        ) {
            filter_rows_for_context(&mut page.rows, &query.context);
        }
        page
    };
    let wire = crate::mapping::view(&page)
        .and_then(serde_json::to_value)
        .map_err(|e| Refusal::new(Code::Failed, Reason::new("SW_DAEMON_ERROR"), e.to_string()))?;
    if let Some(delegation) = &reader.delegation {
        record(
            daemon,
            reader,
            delegation,
            &query,
            wire.to_string().len(),
            page.cursor,
        )
        .await?;
    }
    Ok(wire)
}

/// Records what a run was answered on its grant.
pub async fn record(
    daemon: &Daemon,
    reader: &Reader,
    delegation: &Delegation,
    query: &Query,
    bytes: usize,
    cursor: sw_kernel::Cursor,
) -> Result<(), Refusal> {
    let read = Read {
        run: reader.principal.clone(),
        delegation: delegation.clone(),
        acting: Acting::Reading,
        view: query.name.clone(),
        arguments_digest: arguments_digest(query)?,
        bytes: bytes as u64,
        cursor,
    };
    daemon
        .record_read(read)
        .await
        .map_err(|e| errors::refusal_of(&e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query as AxumQuery;
    use axum::http::Uri;

    #[test]
    fn extra_view_query_parameters_are_forwarded_for_http_reads() {
        let uri: Uri = "/v1/views/facts?machine=firecracker/int-9739&repo=frontends/frontend&fields=checkout,readiness&rows=100"
            .parse()
            .expect("uri");
        let AxumQuery(query) =
            AxumQuery::<crate::routes::GetViewQuery>::try_from_uri(&uri).expect("parse query");
        assert_eq!(query.rows, Some(100));
        let args = query_arguments(&query);
        assert_eq!(
            args.get("machine").map(String::as_str),
            Some("firecracker/int-9739")
        );
        assert_eq!(
            args.get("repo").map(String::as_str),
            Some("frontends/frontend")
        );
        assert_eq!(
            args.get("fields").map(String::as_str),
            Some("checkout,readiness")
        );
        assert!(!args.contains_key("rows"));
    }
}
