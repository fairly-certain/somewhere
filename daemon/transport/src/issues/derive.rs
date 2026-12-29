//! Fleet host, coverage, and machine issue derivation for the `issues` View.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sw_kernel::{CoverageStatus, Freshness};

use super::humanize::humanize_provider;
use super::signals::{
    bool_field, collect_alert_issues, collect_module_issues, collect_provider_issues,
    collect_readiness_issues, merge_issues, non_empty,
};
use super::{
    CATEGORY_DRIFT, CATEGORY_HOST, CATEGORY_MACHINE, CATEGORY_RESOURCE, IssueRow, IssuesInput,
    SEVERITY_INFO, SEVERITY_WARN, str_field,
};

fn is_authority_source(source: &str) -> bool {
    source.starts_with("dmn_") && !source.contains('/')
}

fn host_identity_key(name: &str, source: &str, backend: &str) -> String {
    let (name, src, backend) = (name.trim(), source.trim(), backend.trim());
    if !src.is_empty() && src != name {
        format!("{name}@{src}")
    } else if !backend.is_empty() {
        format!("{name}@{backend}")
    } else {
        name.to_owned()
    }
}

fn host_display_label(name: &str, source: &str) -> String {
    let name = name.trim();
    let mut src = source.trim();
    if let Some((_, after)) = src.split_once('/') {
        src = after.trim();
    }
    if !src.is_empty() && src != name && src != "local" {
        format!("{name} [{src}]")
    } else {
        name.to_owned()
    }
}

fn host_label_for_source(source: &str, peer_names: &BTreeMap<String, String>) -> String {
    if let Some((origin, _)) = source.split_once('/') {
        peer_names
            .get(origin)
            .cloned()
            .unwrap_or_else(|| origin.to_owned())
    } else {
        source.to_owned()
    }
}

fn build_peer_owned_keys(input: &IssuesInput) -> BTreeSet<String> {
    let mut keys: BTreeSet<String> = input
        .peer_owned
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if keys.is_empty() {
        return keys;
    }
    // Expand peer-owned resource names with the matching remote peer machine row's IDs
    // (e.g. `boat/ml-lab-base` -> `bx_242xz64c`) so local observations of the same cloud
    // resource suppress duplicate "outside daemon ownership" warnings by either identifier.
    for row in &input.machines_rows {
        let owner = str_field(row, "owner");
        if owner.is_empty() || owner == input.local_daemon_id {
            continue;
        }
        let current = row.get("current").unwrap_or(row);
        let fleet = current.get("fleet").unwrap_or(&Value::Null);
        let name = match str_field(current, "machine") {
            "" => str_field(fleet, "name"),
            n => n,
        };
        let provider = match str_field(current, "provider_instance") {
            "" => str_field(fleet, "provider"),
            p => p,
        };
        let target = match str_field(fleet, "target") {
            "" if !provider.is_empty() && !name.is_empty() && !name.contains('/') => {
                format!("{provider}/{name}")
            }
            "" => name.to_owned(),
            t => t.to_owned(),
        };
        let res_id = current
            .get("resource")
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let ext_id = str_field(current, "external_id");
        let candidates = [target.as_str(), name, res_id, ext_id];
        if candidates
            .iter()
            .any(|c| !c.is_empty() && keys.contains(&c.to_ascii_lowercase()))
        {
            for c in candidates {
                if !c.is_empty() {
                    keys.insert(c.to_ascii_lowercase());
                }
            }
        }
    }
    keys
}

struct DeriveState {
    covered_providers: BTreeSet<(Option<String>, String)>,
    local_provider_instances: BTreeSet<String>,
    local_provider_issues: BTreeSet<String>,
    failed_authorities: BTreeSet<String>,
    failed_sources: BTreeSet<String>,
}

/// Derives deduplicated, deterministically sorted [`IssueRow`]s from [`IssuesInput`].
pub fn derive_issues(input: &IssuesInput) -> Vec<IssueRow> {
    let mut raw: Vec<IssueRow> = Vec::new();
    let mut seen_messages: BTreeSet<String> = BTreeSet::new();
    let mut alert_untracked: BTreeSet<String> = BTreeSet::new();
    let peer_owned_keys = build_peer_owned_keys(input);

    collect_alert_issues(
        &input.notifications_rows,
        &peer_owned_keys,
        &mut raw,
        &mut seen_messages,
        &mut alert_untracked,
    );

    let mut state = DeriveState {
        covered_providers: BTreeSet::new(),
        local_provider_instances: BTreeSet::new(),
        local_provider_issues: BTreeSet::new(),
        failed_authorities: BTreeSet::new(),
        failed_sources: BTreeSet::new(),
    };
    let source_host_name = index_source_host_names(input);

    collect_provider_issues(
        input,
        &mut state.covered_providers,
        &mut state.local_provider_instances,
        &mut state.local_provider_issues,
        &mut raw,
    );
    collect_coverage_issues(input, &source_host_name, &mut state, &mut raw);

    let stuck_sources = index_stuck_sources(&input.machines_rows);
    collect_host_issues(
        input,
        &state.failed_authorities,
        &mut state.failed_sources,
        &seen_messages,
        &stuck_sources,
        &mut raw,
    );
    collect_machine_issues(
        input,
        &state.failed_authorities,
        &state.failed_sources,
        &alert_untracked,
        &peer_owned_keys,
        &mut raw,
    );
    collect_readiness_issues(
        &input.readiness_rows,
        &mut state.local_provider_instances,
        &mut state.local_provider_issues,
        &mut raw,
    );
    collect_module_issues(&input.modules_rows, &mut raw);
    super::updates::collect_update_issues(
        &input.updates_rows,
        &input.local_daemon_id,
        &input.peer_names,
        &mut raw,
    );
    super::bindings::collect_binding_issues(
        &input.bindings_rows,
        &input.local_daemon_id,
        &input.peer_names,
        &mut raw,
    );

    merge_issues(raw)
}

fn index_source_host_names(input: &IssuesInput) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for row in &input.hosts_rows {
        let current = row.get("current").unwrap_or(row);
        let (source, name) = (str_field(row, "source"), str_field(current, "name"));
        if !source.is_empty() && !name.is_empty() {
            map.insert(source.to_owned(), name.to_owned());
        }
    }
    for row in &input.machines_rows {
        let current = row.get("current").unwrap_or(row);
        let (source, host) = (str_field(row, "source"), str_field(current, "host"));
        if !source.is_empty() && !host.is_empty() {
            map.entry(source.to_owned())
                .or_insert_with(|| host.to_owned());
        }
    }
    map
}

fn index_stuck_sources(machines_rows: &[Value]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for row in machines_rows {
        let current = row.get("current").unwrap_or(row);
        let fleet = current.get("fleet").unwrap_or(&Value::Null);
        if bool_field(fleet, "stuck") {
            out.insert(str_field(row, "source").to_owned());
        }
    }
    out
}

fn collect_coverage_issues(
    input: &IssuesInput,
    source_host_name: &BTreeMap<String, String>,
    state: &mut DeriveState,
    raw: &mut Vec<IssueRow>,
) {
    for cov in &input.machines_coverage {
        if is_authority_source(&cov.source) {
            if cov.status != CoverageStatus::Checked {
                state.failed_authorities.insert(cov.source.clone());
                let label = input
                    .peer_names
                    .get(&cov.source)
                    .cloned()
                    .unwrap_or_else(|| cov.source.clone());
                let detail = non_empty(cov.detail.as_deref())
                    .unwrap_or_else(|| "peer daemon unreachable; showing last known rows".into());
                let (title, hint) = if detail.starts_with("Syncing catalogue")
                    || detail.starts_with("Refreshing catalogue")
                {
                    (
                        format!("{label}: syncing catalogue"),
                        "Wait for catalogue synchronisation to finish; controls re-enable once current",
                    )
                } else if detail.starts_with("Replication blocked") {
                    (
                        format!("{label}: replication blocked"),
                        "Check sw admin daemon status and swd.log on both hosts; update both daemons to matching builds if needed",
                    )
                } else {
                    (
                        format!("{label}: unreachable"),
                        "Check Tailscale connectivity and swd on the peer host",
                    )
                };
                raw.push(IssueRow {
                    id: format!("host:{}:error", cov.source),
                    category: CATEGORY_HOST.into(),
                    severity: SEVERITY_WARN.into(),
                    host: Some(label.clone()),
                    machine: None,
                    context: None,
                    title,
                    detail,
                    hint: Some(hint.into()),
                    stale: true,
                    ..IssueRow::default()
                });
            }
            continue;
        }
        if cov.status != CoverageStatus::Checked {
            let (owner_opt, inst) = match cov.source.split_once('/') {
                Some((origin, rest)) => (Some(origin.to_owned()), rest),
                None => (None, cov.source.as_str()),
            };
            if let Some(origin) = owner_opt.as_deref()
                && state.failed_authorities.contains(origin)
            {
                continue;
            }
            state.failed_sources.insert(cov.source.clone());
            if state
                .covered_providers
                .contains(&(owner_opt.clone(), inst.to_owned()))
            {
                continue;
            }
            let host_name = source_host_name
                .get(&cov.source)
                .cloned()
                .unwrap_or_else(|| host_label_for_source(&cov.source, &input.peer_names));
            let peer_name = owner_opt.as_deref().map(|origin| {
                input
                    .peer_names
                    .get(origin)
                    .map(String::as_str)
                    .unwrap_or(origin)
            });
            let raw_detail = non_empty(cov.detail.as_deref())
                .unwrap_or_else(|| "provider coverage unavailable".into());
            let h = humanize_provider(inst, "", "unavailable", &raw_detail, peer_name);
            if owner_opt.is_none() {
                state.local_provider_instances.insert(inst.to_owned());
                state.local_provider_issues.insert(inst.to_owned());
            }
            raw.push(IssueRow {
                id: format!("host:{}@{}:error", host_name, cov.source),
                category: CATEGORY_HOST.into(),
                severity: SEVERITY_WARN.into(),
                host: if owner_opt.is_none() {
                    None
                } else {
                    non_empty(Some(&host_name))
                },
                machine: None,
                context: None,
                title: h.title,
                detail: h.detail,
                hint: h.hint,
                instance: non_empty(Some(inst)),
                remediation: h.remediation,
                technical_detail: h.technical_detail,
                stale: cov.freshness != Freshness::Current,
            });
        }
    }
}

fn collect_host_issues(
    input: &IssuesInput,
    failed_authorities: &BTreeSet<String>,
    failed_sources: &mut BTreeSet<String>,
    seen_messages: &BTreeSet<String>,
    stuck_sources: &BTreeSet<String>,
    raw: &mut Vec<IssueRow>,
) {
    for row in &input.hosts_rows {
        let source = str_field(row, "source");
        if failed_sources.contains(source)
            || source
                .split_once('/')
                .is_some_and(|(o, _)| failed_authorities.contains(o))
        {
            continue;
        }
        let current = row.get("current").unwrap_or(row);
        let host_name = match str_field(current, "name") {
            "" => host_label_for_source(source, &input.peer_names),
            n => n.to_owned(),
        };
        let host_key = host_identity_key(&host_name, source, str_field(current, "backend"));
        let display = host_display_label(&host_name, source);

        let err = str_field(current, "error");
        if !err.is_empty() {
            failed_sources.insert(source.to_owned());
            raw.push(IssueRow {
                id: format!("host:{host_key}:error"),
                category: CATEGORY_HOST.into(),
                severity: SEVERITY_WARN.into(),
                host: non_empty(Some(&host_name)),
                machine: None,
                context: None,
                title: format!("{display}: error"),
                detail: err.to_owned(),
                hint: non_empty(current.get("hint").and_then(Value::as_str)),
                ..IssueRow::default()
            });
            continue;
        }

        let warn = str_field(current, "warning");
        if !warn.is_empty() {
            let lower = warn.to_ascii_lowercase();
            let dup = seen_messages.contains(&lower)
                || (stuck_sources.contains(source)
                    && lower.contains("stuck in a transitional state"));
            if !dup {
                raw.push(IssueRow {
                    id: format!("host:{host_key}:warning"),
                    category: CATEGORY_HOST.into(),
                    severity: SEVERITY_WARN.into(),
                    host: non_empty(Some(&host_name)),
                    machine: None,
                    context: None,
                    title: format!("{display}: host warning"),
                    detail: warn.to_owned(),
                    hint: non_empty(current.get("hint").and_then(Value::as_str)),
                    ..IssueRow::default()
                });
            }
        }

        if let Some(res) = current.get("resources") {
            let r_warn = str_field(res, "warning");
            if !r_warn.is_empty() {
                raw.push(IssueRow {
                    id: format!("host:{host_key}:resources"),
                    category: CATEGORY_RESOURCE.into(),
                    severity: SEVERITY_WARN.into(),
                    host: non_empty(Some(&host_name)),
                    machine: None,
                    context: None,
                    title: format!("{display}: resource pressure"),
                    detail: r_warn.to_owned(),
                    ..IssueRow::default()
                });
            }
            let rt_err = str_field(res, "runtime_error");
            if !rt_err.is_empty() {
                raw.push(IssueRow {
                    id: format!("host:{host_key}:runtime"),
                    category: CATEGORY_RESOURCE.into(),
                    severity: SEVERITY_WARN.into(),
                    host: non_empty(Some(&host_name)),
                    machine: None,
                    context: None,
                    title: format!("{display}: runtime metrics unavailable"),
                    detail: rt_err.to_owned(),
                    ..IssueRow::default()
                });
            }
        }
    }
}

fn collect_machine_issues(
    input: &IssuesInput,
    failed_authorities: &BTreeSet<String>,
    failed_sources: &BTreeSet<String>,
    alert_untracked: &BTreeSet<String>,
    peer_owned_keys: &BTreeSet<String>,
    raw: &mut Vec<IssueRow>,
) {
    for row in &input.machines_rows {
        let (source, owner) = (str_field(row, "source"), str_field(row, "owner"));
        let reachable = row
            .get("reachable")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if !reachable
            || failed_sources.contains(source)
            || (!owner.is_empty() && failed_authorities.contains(owner))
            || source
                .split_once('/')
                .is_some_and(|(o, _)| failed_authorities.contains(o))
        {
            continue;
        }
        let current = row.get("current").unwrap_or(row);
        let fleet = current.get("fleet").unwrap_or(&Value::Null);
        let state = match str_field(current, "observed") {
            "" => str_field(fleet, "state"),
            s => s,
        };
        let stuck = bool_field(fleet, "stuck");
        let name = match str_field(current, "machine") {
            "" => str_field(fleet, "name"),
            n => n,
        };
        let provider = match str_field(current, "provider_instance") {
            "" => str_field(fleet, "provider"),
            p => p,
        };
        let target = match str_field(fleet, "target") {
            "" if !provider.is_empty() && !name.is_empty() && !name.contains('/') => {
                format!("{provider}/{name}")
            }
            "" => name.to_owned(),
            t => t.to_owned(),
        };
        let res_id = current
            .get("resource")
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let ext_id = str_field(current, "external_id");
        let is_local_row = owner.is_empty() || owner == input.local_daemon_id;
        let owned_by_peer = (!res_id.is_empty()
            && peer_owned_keys.contains(&res_id.to_ascii_lowercase()))
            || (!ext_id.is_empty() && peer_owned_keys.contains(&ext_id.to_ascii_lowercase()))
            || (!target.is_empty() && peer_owned_keys.contains(&target.to_ascii_lowercase()));
        let unaccounted = !owned_by_peer
            && (bool_field(fleet, "unaccounted")
                || (is_local_row
                    && ((!res_id.is_empty() && input.ownership_unaccounted.contains(res_id))
                        || (!target.is_empty() && input.ownership_unaccounted.contains(&target)))));
        let health_err = if state.eq_ignore_ascii_case("running") {
            fleet
                .get("health")
                .map(|h| str_field(h, "error"))
                .unwrap_or("")
        } else {
            ""
        };
        let guest_update = (bool_field(current, "guest_update_available")
            || bool_field(fleet, "guest_update_available"))
            && !stuck;
        let cli_drift = (str_field(fleet, "version_status") == "drift"
            || bool_field(fleet, "sw_drift"))
            && !stuck;

        if !stuck && !unaccounted && health_err.is_empty() && !guest_update && !cli_drift {
            continue;
        }

        let host_name = match str_field(current, "host") {
            "" => host_label_for_source(source, &input.peer_names),
            h => h.to_owned(),
        };
        let host_key = host_identity_key(&host_name, source, provider);
        let row_ctx = non_empty(Some(str_field(current, "context")))
            .or_else(|| non_empty(Some(str_field(row, "context"))));
        let sw_ver = match str_field(fleet, "sw_version") {
            "" => str_field(current, "guestd_version"),
            v => v,
        };

        if stuck {
            let stuck_for = str_field(fleet, "stuck_for");
            let detail = if stuck_for.is_empty() {
                format!("stuck in {state} state")
            } else {
                format!("stuck in {state} state for {stuck_for}")
            };
            raw.push(IssueRow {
                id: format!("machine:{host_key}:{target}:stuck"),
                category: CATEGORY_MACHINE.into(),
                severity: SEVERITY_WARN.into(),
                host: non_empty(Some(&host_name)),
                machine: non_empty(Some(&target)),
                context: row_ctx.clone(),
                title: format!("{target}: stuck"),
                detail,
                hint: Some(format!("Restart the machine provider on {host_name}")),
                ..IssueRow::default()
            });
        }
        if unaccounted
            && !alert_untracked.contains(&target.to_ascii_lowercase())
            && (name.is_empty() || !alert_untracked.contains(&name.to_ascii_lowercase()))
        {
            raw.push(IssueRow {
                id: format!("machine:{host_key}:{target}:unaccounted"),
                category: CATEGORY_MACHINE.into(),
                severity: SEVERITY_WARN.into(),
                host: non_empty(Some(&host_name)),
                machine: non_empty(Some(&target)),
                context: row_ctx.clone(),
                title: format!("{target}: unaccounted"),
                detail: "running outside daemon ownership".into(),
                hint: Some(format!("sw fleet adopt {target}")),
                ..IssueRow::default()
            });
        }
        if !health_err.is_empty() {
            raw.push(IssueRow {
                id: format!("machine:{host_key}:{target}:health"),
                category: CATEGORY_MACHINE.into(),
                severity: SEVERITY_WARN.into(),
                host: non_empty(Some(&host_name)),
                machine: non_empty(Some(&target)),
                context: row_ctx.clone(),
                title: format!("{target}: stack health unavailable"),
                detail: health_err.to_owned(),
                ..IssueRow::default()
            });
        }
        let drift_sev = if state.eq_ignore_ascii_case("running") {
            SEVERITY_WARN
        } else {
            SEVERITY_INFO
        };
        if guest_update {
            let detail = if sw_ver.is_empty() {
                "guest daemon update available".into()
            } else {
                format!("guest daemon {sw_ver} is behind target release")
            };
            raw.push(IssueRow {
                id: format!("machine:{host_key}:{target}:guest-update"),
                category: CATEGORY_DRIFT.into(),
                severity: drift_sev.into(),
                host: non_empty(Some(&host_name)),
                machine: non_empty(Some(&target)),
                context: row_ctx.clone(),
                title: format!("{target}: guest daemon update available"),
                detail,
                hint: Some("sw fleet converge".into()),
                ..IssueRow::default()
            });
        }
        if cli_drift {
            let detail = if sw_ver.is_empty() {
                "guest CLI companion version differs from host".into()
            } else {
                format!("guest running {sw_ver} (differs from host)")
            };
            raw.push(IssueRow {
                id: format!("machine:{host_key}:{target}:drift"),
                category: CATEGORY_DRIFT.into(),
                severity: drift_sev.into(),
                host: non_empty(Some(&host_name)),
                machine: non_empty(Some(&target)),
                context: row_ctx,
                title: format!("{target}: version drift"),
                detail,
                hint: Some(format!("sw machine sync-cli {target}")),
                ..IssueRow::default()
            });
        }
    }
}
