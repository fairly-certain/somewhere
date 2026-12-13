//! Alert, readiness, provider, and merge helpers for the `issues` View.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::{
    CATEGORY_ALERT, CATEGORY_DIAGNOSTIC, CATEGORY_MODULE, CATEGORY_PROVIDER, CATEGORY_RESOURCE,
    IssueRow, IssuesInput, SEVERITY_CRITICAL, SEVERITY_INFO, SEVERITY_WARN, str_field,
};

const FLEET_ALERT_CODES: [&str; 3] = [
    "SW_UNTRACKED_CLOUD_RESOURCES",
    "SW_BILLING_UNMANAGEABLE",
    "SW_DELETE_RESURRECTED",
];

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
            stale: false,
        });
    }
}

pub(super) fn collect_readiness_issues(readiness_rows: &[Value], raw: &mut Vec<IssueRow>) {
    for row in readiness_rows {
        let current = row.get("current").unwrap_or(row);
        if current.get("holds").and_then(Value::as_bool) != Some(false) {
            continue;
        }
        let step = str_field(current, "step");
        let detail = str_field(current, "detail");
        if step.is_empty() || (step == "tailnet" && detail.contains("without --tailnet")) {
            continue;
        }
        let subject = match str_field(current, "subject") {
            "" => str_field(current, "key")
                .split_once('#')
                .map(|(a, _)| a)
                .unwrap_or("daemon"),
            s => s,
        };
        let (category, severity) = if step == "disk headroom" || step == "memory pressure" {
            (CATEGORY_RESOURCE, SEVERITY_CRITICAL)
        } else {
            (CATEGORY_DIAGNOSTIC, SEVERITY_WARN)
        };
        let title = if subject == "daemon" {
            format!("host: {step}")
        } else {
            format!("{subject}: {step}")
        };
        raw.push(IssueRow {
            id: format!("readiness:{subject}:{step}"),
            category: category.into(),
            severity: severity.into(),
            host: None,
            machine: (subject != "daemon" && subject != "vpn" && subject != "machine")
                .then(|| subject.to_owned()),
            context: None,
            title,
            detail: detail.to_owned(),
            hint: extract_fix_hint(current.get("fix")),
            stale: str_field(current, "freshness") == "stale",
        });
    }
}

pub(super) fn collect_provider_issues(input: &IssuesInput, raw: &mut Vec<IssueRow>) {
    for row in &input.providers_rows {
        let current = row.get("current").unwrap_or(row);
        if bool_field(current, "catalog_only") {
            continue;
        }
        let health = str_field(current, "health");
        if health.is_empty()
            || health.eq_ignore_ascii_case("healthy")
            || health.eq_ignore_ascii_case("ok")
        {
            continue;
        }
        let instance = match str_field(current, "instance") {
            "" => str_field(current, "name"),
            i => i,
        };
        if instance.is_empty() {
            continue;
        }
        let detail = match (str_field(current, "detail"), str_field(current, "error")) {
            (d, _) if !d.is_empty() => d.to_owned(),
            (_, e) if !e.is_empty() => e.to_owned(),
            _ => format!("provider health is {health}"),
        };
        let owner = str_field(row, "owner");
        let host = (!owner.is_empty() && owner != input.local_daemon_id).then(|| {
            input
                .peer_names
                .get(owner)
                .cloned()
                .unwrap_or_else(|| owner.to_owned())
        });
        raw.push(IssueRow {
            id: format!("provider:{instance}:health"),
            category: CATEGORY_PROVIDER.into(),
            severity: SEVERITY_WARN.into(),
            host,
            machine: None,
            context: None,
            title: format!("provider {instance}: {health}"),
            detail,
            hint: Some("sw provider list --refresh".into()),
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
            stale: false,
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

struct ExtractedAlert {
    code: String,
    severity: String,
    subject: String,
    message: String,
    hint: String,
}

fn extract_alerts(rows: &[Value]) -> Vec<ExtractedAlert> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for row in rows {
        if row.get("alert").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let Some(code) = classify_fleet_alert(row) else {
            continue;
        };
        let subject = str_field(row, "subject").to_owned();
        let message = alert_message(&code, row);
        let hint = alert_hint(&code, row);
        if !seen.insert(format!("{code}\0{subject}\0{message}")) {
            continue;
        }
        out.push(ExtractedAlert {
            code,
            severity: SEVERITY_CRITICAL.into(),
            subject,
            message,
            hint,
        });
    }
    out
}

fn classify_fleet_alert(row: &Value) -> Option<String> {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(current) = row.get("current") {
        for key in [
            "reason",
            "code",
            "reason_code",
            "alert_code",
            "error_reason",
        ] {
            let s = str_field(current, key);
            if !s.is_empty() {
                candidates.push(s);
            }
        }
        if let Some(err) = current.get("error") {
            for key in ["reason", "code"] {
                let s = str_field(err, key);
                if !s.is_empty() {
                    candidates.push(s);
                }
            }
        }
    }
    for key in ["rule", "reason", "subject", "message"] {
        let s = str_field(row, key);
        if !s.is_empty() {
            candidates.push(s);
        }
    }
    for candidate in candidates {
        for code in FLEET_ALERT_CODES {
            if candidate.contains(code) {
                return Some(code.to_owned());
            }
        }
    }
    None
}

fn alert_message(code: &str, row: &Value) -> String {
    let msg = str_field(row, "message");
    if !msg.is_empty() {
        return msg.to_owned();
    }
    if let Some(current) = row.get("current") {
        for key in ["message", "detail", "summary"] {
            let s = str_field(current, key);
            if !s.is_empty() {
                return s.to_owned();
            }
        }
    }
    match code {
        "SW_UNTRACKED_CLOUD_RESOURCES" => {
            "provider reports live cloud resources outside daemon ownership".into()
        }
        "SW_BILLING_UNMANAGEABLE" => {
            "provider billing state cannot be reconciled automatically".into()
        }
        "SW_DELETE_RESURRECTED" => "a deleted cloud resource reappeared on the provider".into(),
        _ => code.to_owned(),
    }
}

fn alert_hint(code: &str, row: &Value) -> String {
    if let Some(current) = row.get("current") {
        let h = str_field(current, "hint");
        if !h.is_empty() {
            return h.to_owned();
        }
    }
    match code {
        "SW_UNTRACKED_CLOUD_RESOURCES" => {
            "Run `sw provider list --refresh` to refresh counts and `sw ownership` to inspect unmatched resources."
                .into()
        }
        "SW_BILLING_UNMANAGEABLE" => {
            "Inspect the provider dashboard and run `sw provider list --refresh`.".into()
        }
        "SW_DELETE_RESURRECTED" => {
            "Run `sw machine destroy --yes --force` or delete the instance in the provider console."
                .into()
        }
        _ => String::new(),
    }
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
