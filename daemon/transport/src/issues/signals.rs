//! Alert, readiness, provider, and merge helpers for the `issues` View.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::alerts::extract_alerts;
use super::humanize::{
    humanize_provider, humanize_readiness, humanize_schedule, is_provider_availability_step,
};
use super::{
    CATEGORY_ALERT, CATEGORY_DIAGNOSTIC, CATEGORY_MODULE, CATEGORY_PROVIDER, CATEGORY_RESOURCE,
    IssueRow, IssuesInput, SEVERITY_CRITICAL, SEVERITY_INFO, SEVERITY_WARN, str_field,
};

pub(super) fn severity_rank(sev: &str) -> u8 {
    match sev {
        SEVERITY_CRITICAL => 0,
        SEVERITY_WARN => 1,
        _ => 2,
    }
}

pub(super) fn normalize_severity<'a>(raw: &str, fallback: &'a str) -> &'a str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "error" | "fatal" => SEVERITY_CRITICAL,
        "warn" | "warning" => SEVERITY_WARN,
        "info" => SEVERITY_INFO,
        _ => fallback,
    }
}

pub(super) fn non_empty(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(super) fn bool_field(obj: &Value, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn short_hash_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let d = hasher.finalize();
    format!("{:02x}{:02x}{:02x}{:02x}", d[0], d[1], d[2], d[3])
}

pub(super) fn collect_alert_issues(
    notifications_rows: &[Value],
    peer_owned_keys: &BTreeSet<String>,
    raw: &mut Vec<IssueRow>,
    seen_messages: &mut BTreeSet<String>,
    alert_untracked: &mut BTreeSet<String>,
) {
    let extracted = extract_alerts(notifications_rows);
    let mut key_count: BTreeMap<String, usize> = BTreeMap::new();
    if extracted.len() > 1 {
        for a in &extracted {
            let base = format!(
                "{}:{}",
                if a.code.is_empty() { "alert" } else { &a.code },
                if a.subject.is_empty() {
                    "fleet"
                } else {
                    &a.subject
                }
            );
            *key_count.entry(base).or_insert(0) += 1;
        }
    }
    for a in extracted {
        let code_or = if a.code.is_empty() { "alert" } else { &a.code };
        let subj_or = if a.subject.is_empty() {
            "fleet"
        } else {
            &a.subject
        };
        let base_key = format!("{code_or}:{subj_or}");
        let mut id = format!("alert:{base_key}");
        if key_count.get(&base_key).copied().unwrap_or(0) > 1 && !a.message.is_empty() {
            id.push(':');
            id.push_str(&short_hash_hex(&a.message.to_ascii_lowercase()));
        }
        let title = if a.subject.is_empty() {
            code_or.to_owned()
        } else {
            format!("{code_or} ({})", a.subject)
        };
        if !a.message.is_empty() {
            seen_messages.insert(a.message.to_ascii_lowercase());
        }
        if a.code.to_ascii_uppercase().contains("UNTRACKED") && !a.subject.is_empty() {
            let subj_lc = a.subject.to_ascii_lowercase();
            if peer_owned_keys.contains(&subj_lc) {
                continue;
            }
            alert_untracked.insert(subj_lc);
        }
        raw.push(IssueRow {
            id,
            category: CATEGORY_ALERT.into(),
            severity: normalize_severity(&a.severity, SEVERITY_CRITICAL).into(),
            host: None,
            machine: None,
            context: None,
            title,
            detail: a.message,
            hint: non_empty(Some(&a.hint)),
            ..IssueRow::default()
        });
    }
}

fn readiness_subject(current: &Value) -> &str {
    match str_field(current, "subject") {
        "" => str_field(current, "key")
            .split_once('#')
            .map(|(a, _)| a)
            .unwrap_or("daemon"),
        s => s,
    }
}

fn enrich_provider_from_readiness(
    raw: &mut [IssueRow],
    inst: &str,
    detail: &str,
    fix_hint: Option<&str>,
) {
    let provider_id = format!("provider:local:{inst}:health");
    let Some(existing) = raw.iter_mut().find(|r| r.id == provider_id) else {
        return;
    };
    let current_is_generic = existing
        .technical_detail
        .as_deref()
        .is_none_or(|d| d.trim().is_empty() || d.starts_with("provider health is "));
    if current_is_generic && !detail.trim().is_empty() {
        let h = humanize_provider(inst, "", "unavailable", detail, None);
        existing.title = h.title;
        existing.detail = h.detail;
        existing.remediation = h.remediation.or_else(|| existing.remediation.take());
        existing.technical_detail = h.technical_detail;
        if let Some(hint) = fix_hint {
            existing.hint = Some(hint.to_owned());
        } else if h.hint.is_some() {
            existing.hint = h.hint;
        }
    } else if existing.hint.is_none()
        && let Some(hint) = fix_hint
    {
        existing.hint = Some(hint.to_owned());
    }
}

fn mentions_instance(text: &str, inst: &str) -> bool {
    let inst_lc = inst.trim().to_ascii_lowercase();
    if inst_lc.is_empty() {
        return false;
    }
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .any(|tok| tok == inst_lc)
}

pub(super) fn collect_readiness_issues(
    readiness_rows: &[Value],
    local_provider_instances: &mut BTreeSet<String>,
    schedule_covered_instances: &mut BTreeSet<String>,
    raw: &mut Vec<IssueRow>,
) {
    let provider_issue_instances: BTreeSet<String> = raw
        .iter()
        .filter_map(|r| {
            r.id.strip_prefix("provider:local:")
                .and_then(|rest| rest.strip_suffix(":health"))
                .map(str::to_owned)
        })
        .collect();
    let mut deferred_schedules: Vec<&Value> = Vec::new();
    for row in readiness_rows {
        let current = row.get("current").unwrap_or(row);
        if current.get("holds").and_then(Value::as_bool) != Some(false) {
            continue;
        }
        let step = str_field(current, "step");
        let detail = str_field(current, "detail");
        if step.is_empty()
            || (step == "tailnet" && detail.contains("without --tailnet"))
            || (step == "schedules" && detail.contains("recurring schedule(s) failed"))
        {
            continue;
        }
        if step.starts_with("schedule:") {
            deferred_schedules.push(current);
            continue;
        }
        let subject = readiness_subject(current);
        let fix_hint = extract_fix_hint(current.get("fix"));
        let row_instance = non_empty(current.get("instance").and_then(Value::as_str));
        let is_availability = is_provider_availability_step(step);
        if let Some(subj_inst) = subject.strip_prefix("machine:") {
            let inst = row_instance.as_deref().unwrap_or(subj_inst).trim();
            if is_availability && !inst.is_empty() && provider_issue_instances.contains(inst) {
                enrich_provider_from_readiness(raw, inst, detail, fix_hint.as_deref());
                continue;
            }
        }
        let (category, severity) = if step == "disk headroom" || step == "memory pressure" {
            (CATEGORY_RESOURCE, SEVERITY_CRITICAL)
        } else {
            (CATEGORY_DIAGNOSTIC, SEVERITY_WARN)
        };
        let (instance, h) =
            humanize_readiness(subject, step, detail, fix_hint, row_instance.as_deref());
        if subject.starts_with("machine:")
            && is_availability
            && let Some(inst) = &instance
        {
            local_provider_instances.insert(inst.clone());
            schedule_covered_instances.insert(inst.clone());
        }
        let machine = subject.starts_with("machine:").then(|| subject.to_owned());
        raw.push(IssueRow {
            id: format!("readiness:{subject}:{step}"),
            category: category.into(),
            severity: severity.into(),
            host: None,
            machine,
            context: None,
            title: h.title,
            detail: h.detail,
            hint: h.hint,
            instance,
            remediation: h.remediation,
            technical_detail: h.technical_detail,
            stale: str_field(current, "freshness") == "stale",
        });
    }

    let known_local: BTreeSet<&String> = local_provider_instances
        .union(schedule_covered_instances)
        .collect();
    for current in deferred_schedules {
        let step = str_field(current, "step");
        let detail = str_field(current, "detail");
        let subject = readiness_subject(current);
        let last_reason = non_empty(current.get("last_reason").and_then(Value::as_str));
        let last_message = non_empty(current.get("last_message").and_then(Value::as_str));
        let row_ctx =
            non_empty(current.get("context").and_then(Value::as_str)).filter(|c| c != "default");
        let step_no_ctx = step.split_once('@').map_or(step, |(s, _)| s);
        let row_instance =
            non_empty(current.get("instance").and_then(Value::as_str)).or_else(|| {
                step_no_ctx
                    .strip_prefix("schedule:")
                    .and_then(|s| s.split_once(':'))
                    .and_then(|(_, i)| non_empty(Some(i)))
            });
        let inv_prefix = format!("schedule:{}", sw_names::INVENTORY_POLL_V1);
        if row_ctx.is_none()
            && (step_no_ctx == inv_prefix
                || step_no_ctx
                    .strip_prefix(&inv_prefix)
                    .is_some_and(|rest| rest.starts_with(':')))
        {
            let suppressed = match row_instance.as_deref() {
                Some(inst) => schedule_covered_instances.contains(inst),
                None => {
                    if last_reason.as_deref() != Some("SW_PROVIDER_READ_FAILED") {
                        false
                    } else if known_local.len() == 1 && schedule_covered_instances.len() == 1 {
                        true
                    } else {
                        let matched: Vec<&str> = known_local
                            .iter()
                            .copied()
                            .map(String::as_str)
                            .filter(|inst| {
                                last_message
                                    .as_deref()
                                    .is_some_and(|m| mentions_instance(m, inst))
                                    || mentions_instance(detail, inst)
                            })
                            .collect();
                        matched.len() == 1 && schedule_covered_instances.contains(matched[0])
                    }
                }
            };
            if suppressed {
                continue;
            }
        }
        let h = humanize_schedule(
            step,
            row_instance.as_deref(),
            last_message.as_deref(),
            last_reason.as_deref(),
            detail,
        );
        raw.push(IssueRow {
            id: format!("readiness:{subject}:{step}"),
            category: CATEGORY_DIAGNOSTIC.into(),
            severity: SEVERITY_WARN.into(),
            host: None,
            machine: None,
            context: row_ctx,
            title: h.title,
            detail: h.detail,
            hint: h.hint,
            instance: row_instance,
            remediation: h.remediation,
            technical_detail: h.technical_detail,
            stale: str_field(current, "freshness") == "stale",
        });
    }
}

pub(super) fn collect_provider_issues(
    input: &IssuesInput,
    covered_providers: &mut BTreeSet<(Option<String>, String)>,
    local_provider_instances: &mut BTreeSet<String>,
    local_provider_issues: &mut BTreeSet<String>,
    raw: &mut Vec<IssueRow>,
) {
    for row in &input.providers_rows {
        let current = row.get("current").unwrap_or(row);
        if bool_field(current, "catalog_only") {
            continue;
        }
        let instance = match str_field(current, "instance") {
            "" => str_field(current, "name"),
            i => i,
        };
        if instance.is_empty() {
            continue;
        }
        let owner = str_field(row, "owner");
        let is_local = owner.is_empty() || owner == input.local_daemon_id;
        if is_local {
            local_provider_instances.insert(instance.to_owned());
        }
        let health = str_field(current, "health");
        if health.is_empty()
            || health.eq_ignore_ascii_case("healthy")
            || health.eq_ignore_ascii_case("ok")
        {
            continue;
        }
        let kind = match str_field(current, "kind") {
            "" => str_field(current, "backend"),
            k => k,
        };
        let raw_detail = match (str_field(current, "detail"), str_field(current, "error")) {
            (d, _) if !d.is_empty() => d.to_owned(),
            (_, e) if !e.is_empty() => e.to_owned(),
            _ => format!("provider health is {health}"),
        };
        let (id, host, owner_key) = if is_local {
            local_provider_issues.insert(instance.to_owned());
            (format!("provider:local:{instance}:health"), None, None)
        } else {
            let peer = input
                .peer_names
                .get(owner)
                .cloned()
                .unwrap_or_else(|| owner.to_owned());
            (
                format!("provider:{owner}:{instance}:health"),
                Some(peer),
                Some(owner.to_owned()),
            )
        };
        covered_providers.insert((owner_key, instance.to_owned()));
        let h = humanize_provider(instance, kind, health, &raw_detail, host.as_deref());
        raw.push(IssueRow {
            id,
            category: CATEGORY_PROVIDER.into(),
            severity: SEVERITY_WARN.into(),
            host,
            machine: None,
            context: None,
            title: h.title,
            detail: h.detail,
            hint: h.hint,
            instance: Some(instance.to_owned()),
            remediation: h.remediation,
            technical_detail: h.technical_detail,
            stale: !row
                .get("reachable")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        });
    }
}

fn module_remediation_hint(bundle: &str, reason: &str) -> String {
    match reason {
        "SW_EXTENSION_DIGEST" => format!(
            "Reinstall or update {bundle} via `sw admin bundle update {bundle}` (never overwrite files under bundles/ directly)."
        ),
        "SW_EXTENSION_SIGNATURE" => format!(
            "Re-sign or reinstall {bundle} with a trusted signer via `sw admin bundle install`."
        ),
        "SW_MANIFEST_UNTRUSTED" => format!(
            "Adjust untrusted ceilings in config.toml or reinstall a trusted build of {bundle}."
        ),
        "SW_EXTENSION_INSTALL" => format!(
            "Repair or remove the malformed install of {bundle} and reinstall via `sw admin bundle install`."
        ),
        _ => format!(
            "Inspect `sw mcp read modules` and restart or update {bundle} via `sw admin bundle update {bundle}`."
        ),
    }
}

pub(super) fn collect_module_issues(modules_rows: &[Value], raw: &mut Vec<IssueRow>) {
    for row in modules_rows {
        let current = row.get("current").unwrap_or(row);
        if str_field(current, "state") != "failed" {
            continue;
        }
        let bundle = str_field(current, "bundle");
        if bundle.is_empty() {
            continue;
        }
        let ctx = str_field(current, "context");
        let reason = str_field(current, "reason");
        let detail = match (str_field(current, "detail"), reason) {
            (d, r) if !d.is_empty() && !r.is_empty() && !d.contains(r) => format!("{r}: {d}"),
            (d, _) if !d.is_empty() => d.to_owned(),
            (_, r) if !r.is_empty() => format!("module failed ({r})"),
            _ => "module failed to start".into(),
        };
        let id = if !ctx.is_empty() && ctx != "default" {
            format!("module:{bundle}:{ctx}:start-failed")
        } else {
            format!("module:{bundle}:start-failed")
        };
        let title = if !reason.is_empty() {
            format!("module {bundle}: start failed ({reason})")
        } else {
            format!("module {bundle}: start failed")
        };
        raw.push(IssueRow {
            id,
            category: CATEGORY_MODULE.into(),
            severity: SEVERITY_WARN.into(),
            host: None,
            machine: None,
            context: (!ctx.is_empty() && ctx != "default").then(|| ctx.to_owned()),
            title,
            detail,
            hint: Some(module_remediation_hint(bundle, reason)),
            ..IssueRow::default()
        });
    }
}

/// Deduplicates by ID (keeping the higher severity entry) and sorts deterministically by
/// `(severity_rank, category, host, machine, id)`.
pub fn merge_issues(items: Vec<IssueRow>) -> Vec<IssueRow> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut by_id: BTreeMap<String, IssueRow> = BTreeMap::new();
    for mut item in items {
        item.id = item.id.trim().to_owned();
        if item.id.is_empty() {
            item.id = format!(
                "{}:{}:{}",
                item.category,
                item.host.as_deref().unwrap_or(""),
                item.title
            );
        }
        item.severity = normalize_severity(&item.severity, SEVERITY_WARN).into();
        if let Some(existing) = by_id.get(&item.id) {
            if severity_rank(&item.severity) < severity_rank(&existing.severity) {
                by_id.insert(item.id.clone(), item);
            }
        } else {
            by_id.insert(item.id.clone(), item);
        }
    }
    let mut out: Vec<IssueRow> = by_id.into_values().collect();
    out.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| {
                a.host
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.host.as_deref().unwrap_or(""))
            })
            .then_with(|| {
                a.machine
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.machine.as_deref().unwrap_or(""))
            })
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

fn extract_fix_hint(fix: Option<&Value>) -> Option<String> {
    let fix = fix?;
    if fix.is_null() {
        return None;
    }
    if let Some(args) = fix.get("args").and_then(Value::as_array)
        && let Some(first) = args.first().and_then(Value::as_str).map(str::trim)
        && !first.is_empty()
    {
        return Some(first.to_owned());
    }
    non_empty(fix.get("title").and_then(Value::as_str))
}
