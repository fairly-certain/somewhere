//! Shared `issues` View (`GET /v1/views/issues` / `sw://views/issues`): projects `swd`'s
//! authoritative federated Views (`machines`, `hosts`, `notifications`, `readiness`,
//! `ownership`, `providers`, `peers`) into one deduplicated, deterministically sorted list of
//! attention items so the CLI (`sw status`, `sw fleet`), `sw dashboard`, `clients/web`,
//! `somewhere-desktop`, and MCP agents all consume the exact same rollup.

mod alerts;
mod bindings;
mod derive;
mod humanize;
#[cfg(test)]
mod quality_edge_tests;
#[cfg(test)]
mod quality_tests;
mod signals;
#[cfg(test)]
mod tests;
mod updates;

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Value, json};
use sw_core::Daemon;
use sw_kernel::{
    Budget, Code, Continuation, Coverage, CoverageStatus, Freshness, Omissions, Reason, Refusal,
    ViewPage, ViewRequest,
};

use crate::views::{Query, Reader};

pub use derive::derive_issues;
pub use signals::merge_issues;

/// View name served beside the kernel.
pub const VIEW: &str = "issues";

pub const CATEGORY_ALERT: &str = "alert";
pub const CATEGORY_HOST: &str = "host";
pub const CATEGORY_MACHINE: &str = "machine";
pub const CATEGORY_DRIFT: &str = "drift";
pub const CATEGORY_RESOURCE: &str = "resource";
pub const CATEGORY_PROVIDER: &str = "provider";
pub const CATEGORY_MODULE: &str = "module";
pub const CATEGORY_DIAGNOSTIC: &str = "diagnostic";

pub const SEVERITY_CRITICAL: &str = "critical";
pub const SEVERITY_WARN: &str = "warn";
pub const SEVERITY_INFO: &str = "info";

/// One deduplicated attention item emitted by the `issues` View.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IssueRow {
    pub id: String,
    pub category: String,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub technical_detail: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub stale: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Inputs extracted from `swd`'s Views before pure issue projection.
#[derive(Debug, Default)]
pub struct IssuesInput {
    pub local_daemon_id: String,
    pub machines_rows: Vec<Value>,
    pub machines_coverage: Vec<Coverage>,
    pub hosts_rows: Vec<Value>,
    pub notifications_rows: Vec<Value>,
    pub readiness_rows: Vec<Value>,
    pub ownership_unaccounted: BTreeSet<String>,
    /// Resources currently confirmed-owned by enrolled federated peers (from peer heartbeats).
    pub peer_owned: BTreeSet<String>,
    pub providers_rows: Vec<Value>,
    pub modules_rows: Vec<Value>,
    pub updates_rows: Vec<Value>,
    pub bindings_rows: Vec<Value>,
    pub peer_names: BTreeMap<String, String>,
}

pub(super) fn str_field<'a>(obj: &'a Value, key: &str) -> &'a str {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
}

async fn read_optional_view_all(
    daemon: &Daemon,
    reader: &Reader,
    context: &sw_kernel::ContextId,
    name: &str,
) -> Option<ViewPage> {
    const MAX_PAGES: usize = 16;
    let mut offset = 0usize;
    let mut merged: Option<ViewPage> = None;
    let mut truncated = false;
    for _ in 0..MAX_PAGES {
        let req = ViewRequest {
            view: name.into(),
            operation: None,
            budget: Budget {
                rows: Some(1024),
                bytes: Some(2 << 20),
            },
            offset,
            principal: Some(reader.principal.clone()),
            delegation: reader.delegation.clone(),
            arguments: BTreeMap::new(),
            context: context.clone(),
        };
        let page = daemon.catalogue_view(req).await.ok()?;
        let next_offset = page
            .omissions
            .continuation
            .as_ref()
            .map(|c| c.offset)
            .filter(|&o| o > offset);
        match &mut merged {
            None => merged = Some(page),
            Some(acc) => {
                acc.rows.extend(page.rows);
                acc.omissions = page.omissions;
            }
        }
        match next_offset {
            Some(next) => {
                offset = next;
                truncated = true;
            }
            None => {
                truncated = false;
                break;
            }
        }
    }
    if truncated && let Some(acc) = &mut merged {
        acc.coverage.push(Coverage {
            source: name.into(),
            status: CoverageStatus::Checked,
            freshness: Freshness::Current,
            complete: false,
            observed_at: None,
            received_at: None,
            detail: Some(format!("{name} view exceeded {MAX_PAGES}-page scan cap")),
        });
    }
    merged
}

async fn read_optional_view(
    daemon: &Daemon,
    reader: &Reader,
    context: &sw_kernel::ContextId,
    name: &str,
) -> Option<ViewPage> {
    let req = ViewRequest {
        view: name.into(),
        operation: None,
        budget: Budget {
            rows: Some(1024),
            bytes: Some(2 << 20),
        },
        offset: 0,
        principal: Some(reader.principal.clone()),
        delegation: reader.delegation.clone(),
        arguments: BTreeMap::new(),
        context: context.clone(),
    };
    daemon.catalogue_view(req).await.ok()
}

fn extract_unaccounted(page: Option<&ViewPage>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(page) = page else {
        return out;
    };
    for row in &page.rows {
        if str_field(row, "standing") == "unaccounted" {
            let res = str_field(row, "resource");
            if !res.is_empty() {
                out.insert(res.to_owned());
            }
        }
    }
    out
}

fn extract_peer_names(page: Option<&ViewPage>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(page) = page else {
        return out;
    };
    for row in &page.rows {
        let current = row.get("current").unwrap_or(row);
        let id = {
            let d = str_field(current, "daemon");
            if !d.is_empty() {
                d
            } else {
                str_field(current, "id")
            }
        };
        let display = str_field(current, "display_name");
        if !id.is_empty() && !display.is_empty() {
            let short = display.split('.').next().unwrap_or(display).trim();
            if !short.is_empty() {
                out.insert(id.to_owned(), short.to_owned());
            }
        }
    }
    out
}

/// Computes the `issues` [`ViewPage`] from `daemon`'s in-memory Views.
pub async fn issues_page(
    daemon: &Daemon,
    reader: &Reader,
    query: &Query,
    live: Option<&dyn crate::server::Readiness>,
    all_contexts: bool,
) -> Result<ViewPage, Refusal> {
    issues_page_with_policy(daemon, reader, query, live, None, all_contexts).await
}

pub(crate) async fn issues_page_with_policy(
    daemon: &Daemon,
    reader: &Reader,
    query: &Query,
    live: Option<&dyn crate::server::Readiness>,
    view_policy: Option<&dyn crate::views::ContextViewPolicy>,
    all_contexts: bool,
) -> Result<ViewPage, Refusal> {
    let (
        mut machines_page,
        hosts_page,
        notifications_page,
        mut readiness_page,
        ownership_page,
        providers_page,
        mut modules_page,
        updates_page,
        bindings_page,
        mut peers_page,
    ) = tokio::join!(
        read_optional_view(daemon, reader, &query.context, "machines"),
        read_optional_view(daemon, reader, &query.context, "hosts"),
        read_optional_view(daemon, reader, &query.context, "notifications"),
        read_optional_view(daemon, reader, &query.context, "readiness"),
        read_optional_view(daemon, reader, &query.context, sw_kernel::ledger::VIEW),
        read_optional_view(daemon, reader, &query.context, "providers"),
        read_optional_view_all(daemon, reader, &query.context, sw_kernel::bundle::VIEW),
        read_optional_view(daemon, reader, &query.context, "updates"),
        read_optional_view(daemon, reader, &query.context, "bindings"),
        read_optional_view(daemon, reader, &query.context, "peers"),
    );

    if !all_contexts && let Some(page) = machines_page.as_mut() {
        crate::views::filter_rows_for_context_with_policy(
            &mut page.rows,
            &query.context,
            reader.delegation.is_some(),
            view_policy,
        );
    }
    if !all_contexts && let Some(page) = modules_page.as_mut() {
        crate::views::filter_rows_for_context(&mut page.rows, &query.context);
    }
    if let Some(page) = readiness_page.as_mut() {
        let extra_schedules = crate::schedule_readiness::non_default_context_schedule_rows(
            daemon,
            &query.context,
            all_contexts,
            daemon.now(),
        )
        .await;
        crate::schedule_readiness::merge_unique_rows(&mut page.rows, extra_schedules);
        crate::mapping::readiness(page, None, live, daemon.now());
        if !all_contexts {
            crate::views::filter_rows_for_context(&mut page.rows, &query.context);
        }
    }
    if let Some(page) = peers_page.as_mut() {
        crate::mapping::peers(page);
    }

    let cursor = machines_page
        .as_ref()
        .map(|p| p.cursor)
        .or_else(|| readiness_page.as_ref().map(|p| p.cursor))
        .unwrap_or(crate::stream::now(daemon).await);

    let mut coverage = machines_page
        .as_ref()
        .map(|p| p.coverage.clone())
        .unwrap_or_else(|| {
            vec![Coverage {
                source: "machines".to_owned(),
                status: CoverageStatus::Unavailable,
                freshness: Freshness::Current,
                complete: false,
                observed_at: None,
                received_at: None,
                detail: Some("machines View unavailable when deriving issues".into()),
            }]
        });
    if let Some(mp) = &modules_page {
        for cov in &mp.coverage {
            if !cov.complete || cov.status != CoverageStatus::Checked {
                coverage.push(cov.clone());
            }
        }
    } else {
        coverage.push(Coverage {
            source: sw_kernel::bundle::VIEW.to_owned(),
            status: CoverageStatus::Unavailable,
            freshness: Freshness::Current,
            complete: false,
            observed_at: None,
            received_at: None,
            detail: Some("modules View unavailable when deriving issues".into()),
        });
    }
    // `hosts` is an optional legacy projection. Current daemons expose provider and
    // peer coverage through their registered views.
    for (view_name, missing) in [
        ("notifications", notifications_page.is_none()),
        ("readiness", readiness_page.is_none()),
        ("providers", providers_page.is_none()),
    ] {
        if missing {
            coverage.push(Coverage {
                source: view_name.to_owned(),
                status: CoverageStatus::Unavailable,
                freshness: Freshness::Current,
                complete: false,
                observed_at: None,
                received_at: None,
                detail: Some(format!("{view_name} View unavailable when deriving issues")),
            });
        }
    }

    let input = IssuesInput {
        local_daemon_id: daemon.info().id.to_string(),
        machines_rows: machines_page.map(|p| p.rows).unwrap_or_default(),
        machines_coverage: coverage.clone(),
        hosts_rows: hosts_page.map(|p| p.rows).unwrap_or_default(),
        notifications_rows: notifications_page.map(|p| p.rows).unwrap_or_default(),
        readiness_rows: readiness_page.map(|p| p.rows).unwrap_or_default(),
        ownership_unaccounted: extract_unaccounted(ownership_page.as_ref()),
        peer_owned: daemon.peer_owned_resources().into_keys().collect(),
        providers_rows: providers_page.map(|p| p.rows).unwrap_or_default(),
        modules_rows: modules_page.map(|p| p.rows).unwrap_or_default(),
        updates_rows: updates_page.map(|p| p.rows).unwrap_or_default(),
        bindings_rows: bindings_page.map(|p| p.rows).unwrap_or_default(),
        peer_names: extract_peer_names(peers_page.as_ref()),
    };

    let mut issues = derive_issues(&input);
    apply_query_filters(&mut issues, &query.arguments);

    let offset = query.offset.min(issues.len());
    let max_rows = query.budget.rows.unwrap_or(usize::MAX);
    let max_bytes = query.budget.bytes.unwrap_or(usize::MAX);
    let mut rows: Vec<Value> = Vec::new();
    let mut used_bytes: usize = 0;
    let mut omitted: usize = 0;
    let mut omitted_bytes: usize = 0;

    for item in issues.into_iter().skip(offset) {
        let val = serde_json::to_value(&item).map_err(|e| {
            Refusal::new(
                Code::Failed,
                Reason::new("SW_DAEMON_ERROR"),
                format!("encode issue row: {e}"),
            )
        })?;
        let approx_bytes = val.to_string().len();
        if rows.len() >= max_rows || (!rows.is_empty() && used_bytes + approx_bytes > max_bytes) {
            omitted += 1;
            omitted_bytes += approx_bytes;
            continue;
        }
        used_bytes += approx_bytes;
        rows.push(val);
    }

    let continuation = (omitted > 0).then(|| Continuation {
        at: cursor,
        offset: offset + rows.len(),
    });
    let fold =
        sw_digest::digest(&json!({"view": VIEW, "fold": "sw-transport.issues.v1"}).to_string())
            .map_err(|e| {
                Refusal::new(
                    Code::Failed,
                    Reason::new("SW_DAEMON_ERROR"),
                    format!("issues fold digest: {e}"),
                )
            })?;

    Ok(ViewPage {
        view: VIEW.into(),
        fold,
        cursor,
        budget: Budget {
            rows: Some(rows.len()),
            bytes: Some(used_bytes),
        },
        rows,
        coverage,
        omissions: Omissions {
            rows: omitted,
            bytes: omitted_bytes,
            continuation,
            detail: None,
        },
        skipped: Vec::new(),
        scope: None,
        current: None,
        contradictions: Vec::new(),
        evidence: Vec::new(),
        arguments: None,
    })
}

pub(super) fn apply_query_filters(issues: &mut Vec<IssueRow>, args: &BTreeMap<String, String>) {
    if let Some(sev) = args.get("severity").map(String::as_str) {
        issues.retain(|i| i.severity.eq_ignore_ascii_case(sev.trim()));
    }
    if let Some(cat) = args.get("category").map(String::as_str) {
        issues.retain(|i| i.category.eq_ignore_ascii_case(cat.trim()));
    }
    if let Some(host) = args.get("host").map(String::as_str) {
        issues.retain(|i| {
            i.host
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case(host.trim()))
        });
    }
    if let Some(machine) = args.get("machine").map(|s| s.trim()) {
        issues.retain(|i| {
            i.machine
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case(machine))
                || i.instance.as_deref().is_some_and(|inst| {
                    inst.eq_ignore_ascii_case(machine)
                        || format!("machine:{inst}").eq_ignore_ascii_case(machine)
                })
        });
    }
}
