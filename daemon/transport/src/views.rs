//! Reading a View for a caller, which `GET /v1/views/{name}` and the MCP export's
//! `resources/read` share: who reads, under which delegation, the kernel's Views and the
//! export View's adapters, and the read recorded on a delegated run's grant.
//!
//! A run reads under the grant the `Sw-Delegation` header names: the transport admits it
//! only for the person the grant acts for, checks that the grant holds, reads as the run,
//! and records what the run was answered on the grant, the View, the digest of the read's
//! arguments, the bytes and the cursor, so an export counts what the run read.

use std::collections::BTreeMap;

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
use crate::views_args::parse_refresh_flag;
pub use crate::views_args::validate_query_arguments;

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
    let pos = |secs: Option<i64>| secs.filter(|&s| s >= 0).map(|s| s.to_string());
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
        ("max_age", pos(query.max_age)),
        ("wait", pos(query.wait)),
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
pub(crate) fn filter_rows_for_context(rows: &mut Vec<Value>, context: &ContextId) {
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

/// Identifies host-private upgrade receipt rows (`upgrade_receipt:*`, `upgrade_receipt:error`)
/// that must not leak to non-default Contexts.
fn is_upgrade_receipt_row(row: &Value) -> bool {
    let key = row.get("key").or_else(|| row.pointer("/current/key"));
    let kind = row.pointer("/current/kind").or_else(|| row.get("kind"));
    key.and_then(Value::as_str)
        .is_some_and(|k| k.starts_with("upgrade_receipt:"))
        || matches!(
            kind.and_then(Value::as_str),
            Some("upgrade_receipt" | "upgrade_receipt_error")
        )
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

/// What the `readiness` View says at the moment it is read, beside what its checks last
/// read. A check is a recurring read, and below the store's floor every recurring read holds
/// (F51), so the composition brings the checklist to the moment of the read: a step its
/// check cannot read while it fails, such as the store's disk headroom, and the age of every
/// step that waits for room.
pub trait Readiness: Send + Sync + std::fmt::Debug {
    /// Brings `steps`, every readiness row as the contract writes it, to `now`.
    fn at(&self, steps: &mut Vec<Value>, now: jiff::Timestamp);
    /// Live checked-condition rows (`ConditionRow` JSON) for failed modules in `ctx`.
    fn module_conditions(
        &self,
        _ctx: &sw_kernel::ContextId,
        _all: bool,
        _now: jiff::Timestamp,
    ) -> Vec<Value> {
        Vec::new()
    }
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
    serde_json::to_value(read_wire(daemon, reader, query, live).await?).map_err(view_error)
}

fn view_error(error: serde_json::Error) -> Refusal {
    Refusal::new(
        Code::Failed,
        Reason::new("SW_DAEMON_ERROR"),
        error.to_string(),
    )
}

/// HTTP can return the typed response directly. Only MCP needs a JSON value.
pub(crate) async fn read_wire(
    daemon: &Daemon,
    reader: &Reader,
    query: Query,
    live: Option<&dyn crate::server::Readiness>,
) -> Result<sw_contract::View, Refusal> {
    validate_query_arguments(daemon, &query.name, &query.arguments).await?;
    let all_contexts = query
        .arguments
        .get("all_contexts")
        .map(|raw| crate::context::parse_all_contexts_flag(raw))
        .transpose()?
        .unwrap_or(false);
    if all_contexts && reader.delegation.is_some() {
        return Err(Refusal::new(
            Code::Failed,
            crate::context::SW_REQUEST_CONTEXT,
            "delegated runs cannot read Views across all contexts",
        ));
    }
    if query.name == crate::client_devices::VIEW {
        return Err(Refusal::new(
            Code::DecisionDenied,
            crate::client_devices::SW_CLIENT_DEVICE_FORBIDDEN,
            "the client_devices View is served only at GET /v1/views/client_devices on the local socket",
        ));
    }
    let page = if query.name == "export" {
        export_page(daemon, &query).await?
    } else if query.name == crate::issues::VIEW {
        crate::issues::issues_page(daemon, reader, &query, live, all_contexts).await?
    } else {
        let mut arguments = query.arguments.clone();
        arguments.remove("all_contexts");
        let refresh_now = arguments
            .remove("refresh")
            .map(|raw| parse_refresh_flag(&raw))
            .transpose()?
            .unwrap_or(false);
        let mut request = ViewRequest {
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
        let extra_module_conditions = if matches!(query.name.as_str(), "conditions" | "readiness")
            && let Some(live) = live
        {
            live.module_conditions(&query.context, all_contexts, daemon.now())
        } else {
            Vec::new()
        };
        let extra_context_schedules = if query.name == "readiness" {
            crate::schedule_readiness::non_default_context_schedule_rows(
                daemon,
                &query.context,
                all_contexts,
                daemon.now(),
            )
            .await
        } else {
            Vec::new()
        };
        let requested_offset = request.offset;
        let requested_rows = request.budget.rows;
        let requested_bytes = request.budget.bytes;
        let merging_conditions = query.name == "conditions" && !extra_module_conditions.is_empty();
        let merging_readiness = query.name == "readiness"
            && (!extra_module_conditions.is_empty()
                || !extra_context_schedules.is_empty()
                || !all_contexts);
        let filtering_updates =
            query.name == "updates" && !all_contexts && !query.context.is_default();
        if merging_conditions || merging_readiness || filtering_updates {
            request.offset = 0;
            request.budget.rows = None;
            request.budget.bytes = None;
        }
        let mut page = daemon
            .catalogue_view(request)
            .await
            .map_err(|e| errors::refusal_of(&e))?;
        if query.name == "readiness" {
            for cond in &extra_module_conditions {
                let bundle = cond
                    .pointer("/condition/arguments/bundle")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let reason_code = cond
                    .pointer("/condition/arguments/reason")
                    .and_then(Value::as_str)
                    .unwrap_or("SW_MODULE_FAILED");
                let detail = cond
                    .pointer("/evidence/0/summary")
                    .or_else(|| cond.pointer("/evidence/detail"))
                    .and_then(Value::as_str)
                    .unwrap_or("module failed");
                let observed_at = cond
                    .get("at")
                    .or_else(|| cond.get("observed_at"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| daemon.now().to_string());
                let synth = serde_json::json!({
                    "current": {
                        "subject": "daemon",
                        "step": format!("module:{bundle}"),
                        "state": "failed",
                        "order": 900,
                        "reason": reason_code,
                        "detail": detail,
                    },
                    "observed_at": observed_at,
                    "freshness": "current",
                });
                if readiness_row_matches_args(&synth["current"], &query.arguments) {
                    page.rows.push(synth);
                }
            }
            let matching_schedules: Vec<Value> = extra_context_schedules
                .into_iter()
                .filter(|row| readiness_row_matches_args(&row["current"], &query.arguments))
                .collect();
            crate::schedule_readiness::merge_unique_rows(&mut page.rows, matching_schedules);
            crate::mapping::readiness(
                &mut page,
                query.arguments.get("subject").map(String::as_str),
                live,
                daemon.now(),
            );
            if !all_contexts {
                filter_rows_for_context(&mut page.rows, &query.context);
            }
            if merging_readiness {
                paginate_merged_page(&mut page, requested_offset, requested_rows, requested_bytes);
            }
        }
        if merging_conditions {
            let mut seen: std::collections::BTreeSet<String> = page
                .rows
                .iter()
                .filter_map(|r| r.pointer("/condition/digest").and_then(Value::as_str))
                .map(str::to_owned)
                .collect();
            for row in extra_module_conditions {
                if !condition_row_matches_args(&row, &query.arguments) {
                    continue;
                }
                let digest = row
                    .pointer("/condition/digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if digest.is_empty() || seen.insert(digest) {
                    page.rows.push(row);
                }
            }
            paginate_merged_page(&mut page, requested_offset, requested_rows, requested_bytes);
        }
        if query.name == "peers" {
            crate::mapping::peers(&mut page);
        }
        if filtering_updates {
            page.rows.retain(|row| !is_upgrade_receipt_row(row));
            paginate_merged_page(&mut page, requested_offset, requested_rows, requested_bytes);
        }
        if !all_contexts
            && matches!(
                query.name.as_str(),
                "machines" | "machine-summary" | "endpoints"
            )
        {
            filter_rows_for_context(&mut page.rows, &query.context);
        }
        page
    };
    let cursor = page.cursor;
    let wire = crate::mapping::into_view(page).map_err(view_error)?;
    if let Some(delegation) = &reader.delegation {
        record(
            daemon,
            reader,
            delegation,
            &query,
            serde_json::to_vec(&wire).map_err(view_error)?.len(),
            cursor,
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

fn is_view_meta_arg(key: &str) -> bool {
    const META: &[&str] = &[
        "fields",
        "freshness",
        "max_age",
        "wait",
        "refresh",
        "context",
        "all_contexts",
        "offset",
        "limit",
        "budget_rows",
        "budget_bytes",
        "cursor",
        "since",
        "at",
    ];
    META.contains(&key)
}

fn readiness_row_matches_args(current: &Value, args: &BTreeMap<String, String>) -> bool {
    for (k, v) in args {
        if v.is_empty() || is_view_meta_arg(k) {
            continue;
        }
        let field = match k.as_str() {
            "subject" => current.get("subject").and_then(Value::as_str),
            "step" => current.get("step").and_then(Value::as_str),
            "state" | "status" => current.get("state").and_then(Value::as_str),
            "reason" => current.get("reason").and_then(Value::as_str),
            other => current.get(other).and_then(Value::as_str),
        };
        if !field.is_some_and(|got| got.eq_ignore_ascii_case(v)) {
            return false;
        }
    }
    true
}

fn condition_row_matches_args(row: &Value, args: &BTreeMap<String, String>) -> bool {
    for (k, v) in args {
        if v.is_empty() || is_view_meta_arg(k) {
            continue;
        }
        let field = match k.as_str() {
            "key" | "digest" => row
                .pointer("/condition/digest")
                .or_else(|| row.get("key"))
                .and_then(Value::as_str),
            "type" | "condition_type" | "kind" => row
                .pointer("/condition/type")
                .or_else(|| row.pointer("/condition/kind"))
                .and_then(Value::as_str),
            "subject" => row
                .pointer("/condition/arguments/subject")
                .or_else(|| row.get("subject"))
                .and_then(Value::as_str),
            "bundle" => row
                .pointer("/condition/arguments/bundle")
                .and_then(Value::as_str),
            "reason" => row
                .pointer("/condition/arguments/reason")
                .and_then(Value::as_str),
            "scope" => row
                .get("scope")
                .or_else(|| row.pointer("/condition/scope"))
                .and_then(Value::as_str),
            "holds" => row.get("holds").and_then(Value::as_str),
            other => row
                .pointer(&format!("/condition/arguments/{other}"))
                .or_else(|| row.get(other))
                .and_then(Value::as_str),
        };
        if !field.is_some_and(|got| got.eq_ignore_ascii_case(v)) {
            return false;
        }
    }
    true
}

fn paginate_merged_page(
    page: &mut sw_kernel::ViewPage,
    requested_offset: usize,
    requested_rows: Option<usize>,
    requested_bytes: Option<usize>,
) {
    let total = page.rows.len();
    let start = requested_offset.min(total);
    let max_rows = requested_rows.unwrap_or(usize::MAX);
    let max_bytes = requested_bytes.unwrap_or(usize::MAX);
    let mut kept = Vec::new();
    let mut used_bytes = 0usize;
    for row in page.rows.iter().skip(start).take(max_rows) {
        let size = serde_json::to_vec(row).map_or(0, |b| b.len());
        if !kept.is_empty() && used_bytes.saturating_add(size) > max_bytes {
            break;
        }
        used_bytes = used_bytes.saturating_add(size);
        kept.push(row.clone());
    }
    let end = start + kept.len();
    let omitted_rows = total.saturating_sub(end);
    let omitted_bytes = if omitted_rows > 0 {
        page.rows
            .iter()
            .skip(end)
            .map(|r| serde_json::to_vec(r).map_or(0, |b| b.len()))
            .sum::<usize>()
            .max(1)
    } else {
        0
    };
    page.rows = kept;
    page.budget.rows = requested_rows;
    page.budget.bytes = requested_bytes;
    page.omissions.rows = omitted_rows;
    page.omissions.bytes = omitted_bytes;
    page.omissions.continuation = (omitted_rows > 0).then_some(sw_kernel::Continuation {
        at: page.cursor,
        offset: end,
    });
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

    #[tokio::test]
    async fn updates_view_hides_upgrade_receipt_rows_from_non_default_contexts() {
        use std::sync::Arc;
        use sw_compute::ManualClock;
        use sw_core::Composer;
        use sw_kernel::{
            CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
            FoldSpec, Intent, IntentKey, Receipt, SchemaDoc,
        };

        struct EmitUpdates;
        impl Execute for EmitUpdates {
            fn execute<'a>(
                &'a self,
                _call: EffectCall<'a>,
            ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
                Box::pin(async move {
                    let rows = json!([
                        {"key": "host", "kind": "release", "state": "up_to_date"},
                        {"key": "upgrade_receipt:rcpt-1", "kind": "upgrade_receipt", "detail": "/home/secret/failed", "reason": "health_gate_failed"},
                        {"key": "upgrade_receipt:error", "kind": "upgrade_receipt_error", "error": "line 2: malformed JSON"}
                    ]);
                    Ok(Receipt {
                        provider: sw_core::DAEMON_PROVIDER.into(),
                        native: json!({}),
                        output: serde_json::Map::from_iter([("rows".into(), rows)]),
                        summary: "emitted updates".into(),
                        resource_generation: None,
                    })
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new("2026-12-27T17:10:00Z".parse().unwrap()));
        let mut composer = Composer::new();
        let cap = CapabilityName::new("updates.check.v1").unwrap();
        let mut decl = CapabilityDecl::new(
            cap.clone(),
            SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
            SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
            Effect::RepeatableRead(Arc::new(EmitUpdates)),
            sw_core::DAEMON_PROVIDER,
        );
        decl.publishes = vec!["updates".into(), "operation".into()];
        composer.daemon_capability(decl);
        let fold = FoldSpec {
            view: "updates".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        };
        composer.fold(sw_kernel::ViewDecl::new(fold, cap.clone(), "/rows"));
        let yaml = "version: 1\nlayer: user\nstatements:\n  - id: allow-test\n    when:\n      principal: [\"*@*\", \"dmn_*\"]\n      action: \"*\"\n    effect: allow\n    reason: \"allow test\"\n";
        let policy = sw_kernel::policy::Policy {
            layers: vec![
                sw_kernel::policy::Layer::shipped("test").unwrap(),
                sw_kernel::policy::Layer::parse("user", yaml).unwrap(),
            ],
            ceilings: BTreeMap::new(),
            saved: sw_kernel::policy::Saved::new(
                "approvals",
                vec![sw_kernel::policy::SavedPattern {
                    scope: sw_kernel::policy::LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                }],
            )
            .unwrap(),
            evaluator: FoldSpec {
                view: "evaluator".into(),
                key: "/k".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            }
            .digest()
            .unwrap(),
        };
        let open = sw_core::Open {
            path: &dir.path().join("swd.db"),
            policy,
            kernel: sw_kernel::KernelConfig::default(),
            ids: Box::new(sw_kernel::RngIds::seeded(13)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: sw_core::DriverConfig::default(),
        };
        let daemon = sw_core::driver::open(&composer.compose(1).expect("compose"), open)
            .expect("open daemon")
            .daemon;
        let principal = Principal::Person("tester@example.test".into());
        let op = daemon
            .submit(Intent {
                principal: principal.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("emit-updates").unwrap(),
                capability: cap,
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            })
            .await
            .expect("submit")
            .operation();
        let mut changes = daemon.feed().changes();
        let mut settled = false;
        for _ in 0..100 {
            changes.borrow_and_update();
            if let Ok(Some(read)) = daemon.operation(op).await
                && matches!(
                    read.record.state,
                    sw_kernel::OperationState::Settled(sw_kernel::Terminal::Succeeded)
                )
            {
                settled = true;
                break;
            }
            if changes.changed().await.is_err() {
                break;
            }
        }
        assert!(settled, "emit-updates did not settle");

        let reader = Reader {
            principal,
            delegation: None,
        };
        let default_view = read_wire(
            &daemon,
            &reader,
            Query {
                name: "updates".into(),
                context: ContextId::default(),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("default updates");
        let default_keys: Vec<_> = default_view
            .rows
            .iter()
            .filter_map(|r| r.get("key").and_then(Value::as_str))
            .collect();
        assert!(
            default_keys.contains(&"host")
                && default_keys.contains(&"upgrade_receipt:rcpt-1")
                && default_keys.contains(&"upgrade_receipt:error"),
            "{default_keys:?}"
        );

        let other_view = read_wire(
            &daemon,
            &reader,
            Query {
                name: "updates".into(),
                context: ContextId::new("team-a").unwrap(),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("non-default updates");
        assert!(
            other_view
                .rows
                .iter()
                .all(|r| !is_upgrade_receipt_row(&serde_json::to_value(r).unwrap())),
            "leaked: {:?}",
            other_view.rows
        );
    }
}
