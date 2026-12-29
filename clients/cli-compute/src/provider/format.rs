//! Formatting helpers for `providers` View rows (locality, memory, billing, economics, benchmarks).

use std::path::Path;

use serde_json::Value;

pub(crate) fn format_data_locality(loc: Option<&Value>) -> String {
    let Some(loc) = loc.and_then(Value::as_object) else {
        return "-".to_owned();
    };
    let res = loc
        .get("residency")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let reg = loc
        .get("region")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let jur = loc
        .get("jurisdiction")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if res == "local"
        && (jur.is_empty() || jur == "local")
        && (reg.is_empty() || reg.eq_ignore_ascii_case("local"))
    {
        return "local".to_owned();
    }
    let head = if !res.is_empty() && !reg.is_empty() && !res.eq_ignore_ascii_case(reg) {
        format!("{res} ({reg})")
    } else if !res.is_empty() {
        res.to_owned()
    } else {
        reg.to_owned()
    };
    match (!head.is_empty(), !jur.is_empty()) {
        (true, true) => format!("{head} · {jur}"),
        (true, false) => head,
        (false, true) => jur.to_owned(),
        (false, false) => "-".to_owned(),
    }
}

pub(crate) fn format_provider_memory(cap: Option<&Value>) -> String {
    let Some(cap) = cap.and_then(Value::as_object) else {
        return "-".to_owned();
    };
    if !cap.get("known").and_then(Value::as_bool).unwrap_or(false) {
        return "-".to_owned();
    }
    let total = cap.get("memory_mib").and_then(Value::as_i64).unwrap_or(0);
    let reserved = cap.get("reserved_mib").and_then(Value::as_i64).unwrap_or(0);
    let free = (total - reserved).max(0);
    format!("{free}/{total} MiB")
}

pub(crate) fn format_provider_billing(econ: Option<&Value>) -> String {
    econ.and_then(|e| e.get("billing_model"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("-")
        .to_owned()
}

pub(crate) fn provider_hourly_rate_known(row: &Value) -> (f64, bool) {
    if let Some(econ) = row.get("economics") {
        if econ.get("billing_model").and_then(Value::as_str) == Some("local_free") {
            return (0.0, true);
        }
        if let Some(tier) = default_price_tier(row)
            && let Some(rate) = tier.get("running_usd_per_hour").and_then(Value::as_f64)
        {
            return (rate, true);
        }
    }
    if let Some(rate) = row
        .get("cost")
        .and_then(|c| c.get("per_hour"))
        .and_then(Value::as_f64)
    {
        return (rate, true);
    }
    (0.0, false)
}

fn default_price_tier(row: &Value) -> Option<&Value> {
    let tiers = row
        .get("economics")
        .and_then(|e| e.get("tiers"))
        .and_then(Value::as_array)?;
    if tiers.is_empty() {
        return None;
    }
    let avail: Vec<&Value> = tiers
        .iter()
        .filter(|t| t.get("available").and_then(Value::as_bool) != Some(false))
        .collect();
    if avail.is_empty() {
        return tiers.first();
    }
    if avail.len() == 1 {
        return Some(avail[0]);
    }
    if let Some(def) = avail
        .iter()
        .copied()
        .find(|t| t.get("size").and_then(Value::as_str) == Some("default"))
    {
        return Some(def);
    }
    avail.first().copied()
}

pub(crate) fn format_provider_economics(row: &Value) -> String {
    let mut parts = Vec::new();
    let econ = row.get("economics");
    if let Some(econ) = econ {
        let billing = econ
            .get("billing_model")
            .and_then(Value::as_str)
            .unwrap_or("");
        if billing == "local_free" {
            parts.push("$0.000/h".to_owned());
        } else if let Some(tier) = default_price_tier(row) {
            let size = tier
                .get("size")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let rate = tier
                .get("running_usd_per_hour")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            parts.push(format!("{size} (${rate:.3}/h)"));
        } else if let Some(cost) = row.get("cost") {
            parts.push(format_provider_cost(cost));
        }
        if let Some(allow) = econ.get("allowance") {
            let mut allow_parts = Vec::new();
            if let Some(rem) = allow.get("included_remaining_usd").and_then(Value::as_f64) {
                if let Some(tot) = allow
                    .get("included_total_usd")
                    .and_then(Value::as_f64)
                    .filter(|t| *t > 0.0)
                {
                    allow_parts.push(format!("${rem:.2}/${tot:.2} pool"));
                } else {
                    allow_parts.push(format!("${rem:.2} pool left"));
                }
            }
            if let Some(wallet) = allow.get("wallet_usd").and_then(Value::as_f64) {
                allow_parts.push(format!("${wallet:.2} wallet"));
            }
            if !allow_parts.is_empty() {
                parts.push(allow_parts.join(", "));
            }
        }
        if let Some(q) = econ.get("quotas") {
            if q.get("can_start").and_then(Value::as_bool) == Some(false) {
                let reason = q
                    .get("start_blocked_reason")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if reason.is_empty() {
                    parts.push("starts blocked".to_owned());
                } else {
                    parts.push(format!("blocked: {reason}"));
                }
            }
            if let Some(active) = q.get("active_sandboxes") {
                let used = active.get("used").and_then(Value::as_i64).unwrap_or(0);
                let limit = active.get("limit").and_then(Value::as_i64).unwrap_or(0);
                parts.push(format!("{used}/{limit} running"));
            }
            if let Some(snaps) = q.get("saved_snapshots") {
                let used = snaps.get("used").and_then(Value::as_i64).unwrap_or(0);
                let limit = snaps.get("limit").and_then(Value::as_i64).unwrap_or(0);
                parts.push(format!("{used}/{limit} snapshots"));
            }
            if let Some(day) = q.get("starts_day") {
                let used = day.get("used").and_then(Value::as_i64).unwrap_or(0);
                let limit = day.get("limit").and_then(Value::as_i64).unwrap_or(0);
                parts.push(format!("{used}/{limit} starts/24h"));
            } else if let Some(hour) = q.get("starts_hour") {
                let used = hour.get("used").and_then(Value::as_i64).unwrap_or(0);
                let limit = hour.get("limit").and_then(Value::as_i64).unwrap_or(0);
                parts.push(format!("{used}/{limit} starts/h"));
            }
        }
        if let Some(notes) = econ.get("notes").and_then(Value::as_str).map(str::trim)
            && !notes.is_empty()
        {
            if parts.is_empty() {
                parts.push(notes.to_owned());
            } else {
                for seg in notes.split('·').map(str::trim) {
                    if seg.starts_with("from ")
                        || seg.starts_with("ttl ")
                        || seg.starts_with("bench ")
                    {
                        parts.push(seg.to_owned());
                    }
                }
            }
        }
    } else if let Some(cost) = row.get("cost") {
        parts.push(format_provider_cost(cost));
    }
    if parts.is_empty() {
        return row
            .get("detail")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("-")
            .to_owned();
    }
    parts.join(" · ")
}

fn format_provider_cost(cost: &Value) -> String {
    let per_hour = cost.get("per_hour").and_then(Value::as_f64).unwrap_or(0.0);
    let currency = cost
        .get("currency")
        .and_then(Value::as_str)
        .unwrap_or("USD")
        .trim()
        .to_ascii_uppercase();
    if currency.is_empty() || currency == "USD" {
        if per_hour.abs() < 1e-9 {
            "$0.000/h".to_owned()
        } else {
            format!("${per_hour:.3}/h")
        }
    } else {
        format!("{per_hour:.3} {currency}/h")
    }
}

pub(crate) fn enrich_with_local_benchmark(row: &mut Value, bench_dir: &Path) {
    let Some(notes_existing) = row
        .get("economics")
        .and_then(|e| e.get("notes"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| row.get("economics").is_some().then(String::new))
    else {
        return;
    };
    if notes_existing.contains("bench ") {
        return;
    }
    let inst = row.get("instance").and_then(Value::as_str).unwrap_or("");
    let kind = row.get("kind").and_then(Value::as_str).unwrap_or("");
    let mut candidates = vec![bench_dir.join(format!("{inst}.jsonl"))];
    if !kind.is_empty() && kind != inst {
        candidates.push(bench_dir.join(format!("{kind}.jsonl")));
    }
    for path in candidates {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(rec) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let mut bits = Vec::new();
            if let Some(b) = rec
                .get("bootP50Ms")
                .and_then(Value::as_f64)
                .filter(|v| *v > 0.0)
            {
                bits.push(format!("boot {:.1}s", b / 1000.0));
            }
            if let Some(e) = rec
                .get("execRttP50Ms")
                .and_then(Value::as_f64)
                .filter(|v| *v > 0.0)
            {
                bits.push(format!("exec {}ms", e.round() as i64));
            }
            if bits.is_empty() {
                continue;
            }
            let date = rec
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(|t| t.get(..10))
                .unwrap_or("recent");
            let note = format!("bench {date}: {}", bits.join(", "));
            if let Some(econ) = row.get_mut("economics").and_then(Value::as_object_mut) {
                let merged = if notes_existing.trim().is_empty() {
                    note
                } else {
                    format!("{} · {note}", notes_existing.trim())
                };
                econ.insert("notes".to_owned(), Value::String(merged));
            }
            return;
        }
    }
}
