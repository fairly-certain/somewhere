//! Fleet alert extraction and classification helpers for the `issues` View.

use std::collections::BTreeSet;

use serde_json::Value;

use super::{SEVERITY_CRITICAL, str_field};

const FLEET_ALERT_CODES: [&str; 3] = [
    "SW_UNTRACKED_CLOUD_RESOURCES",
    "SW_BILLING_UNMANAGEABLE",
    "SW_DELETE_RESURRECTED",
];

pub(super) struct ExtractedAlert {
    pub code: String,
    pub severity: String,
    pub subject: String,
    pub message: String,
    pub hint: String,
}

pub(super) fn extract_alerts(rows: &[Value]) -> Vec<ExtractedAlert> {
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
