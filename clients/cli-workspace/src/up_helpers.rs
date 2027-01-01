//! Provider selection, machine ensure, and manifest parsing helpers for `sw up`.

use std::collections::HashMap;

use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::{DaemonClient, machines};
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    machine_provider, match_provider_row, provider_hourly_rate_known, read_provider_rows,
    read_view_unwrapped, submit_and_follow_json,
};

pub(crate) fn is_claim_target(raw: &str) -> bool {
    let s = raw.trim();
    if s.len() >= 3 && s.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let Some((prefix, num)) = s.split_once('-') else {
        return false;
    };
    (2..=16).contains(&prefix.len())
        && prefix.as_bytes()[0].is_ascii_uppercase()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn daemon_offers_tickets_role(client: &DaemonClient) -> bool {
    let cap = sw_names::TICKETS_RESOLVE_V1;
    let mut args = HashMap::new();
    args.insert("capability".to_owned(), cap.to_owned());
    let Ok(rows) = read_view_unwrapped(client, "registry", &args) else {
        return false;
    };
    rows.iter().any(|entry| {
        entry.get("capability").and_then(Value::as_str) == Some(cap)
            && entry
                .get("availability")
                .and_then(|a| a.get("available"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
    })
}

fn local_free_instance(row: &Value) -> Option<&str> {
    if row.get("health")?.as_str()? != "ok"
        || row.pointer("/economics/billing_model")?.as_str()? != "local_free"
    {
        return None;
    }
    row.get("instance")?.as_str()
}

pub(crate) fn select_local_free_provider(client: &DaemonClient) -> CliResult<(String, f64)> {
    let providers = read_provider_rows(client)?;
    if let Some(id) = providers.iter().find_map(local_free_instance) {
        return Ok((id.to_owned(), 0.0));
    }
    Err(CliError::new(
        "SW_UP_NO_LOCAL_PROVIDER",
        "ad-hoc up requires a healthy local_free provider and never spends included_pool or payg implicitly",
    )
    .with_hint("Start Docker or Apple containerization and run `sw doctor`."))
}

pub(crate) fn ensure_workspace_machine(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    slug: &str,
    preferred: Option<&str>,
    require_local_free: bool,
    key: Option<&str>,
    no_wait: bool,
) -> CliResult<(String, String, f64, Option<String>, bool)> {
    let providers = read_provider_rows(client)?;
    let preferred = preferred.filter(|s| !s.is_empty() && *s != "auto");
    if require_local_free
        && !providers
            .iter()
            .filter_map(local_free_instance)
            .any(|id| Some(id) == preferred)
    {
        return Err(CliError::new(
            "SW_UP_NO_LOCAL_PROVIDER",
            "the selected local provider is no longer available",
        ));
    }
    let (prefix, name) = slug
        .split_once('/')
        .map_or((None, slug), |(id, name)| (Some(id), name));
    let requested = preferred.or(prefix);
    let target = match preferred {
        Some(id) => format!("{id}/{name}"),
        None => slug.to_owned(),
    };
    match machines::resolve_workspace(client, Some(&target)) {
        Ok(existing) => {
            if prefix.is_some_and(|id| id != existing.provider_instance && id != existing.provider)
            {
                return Err(CliError::new(
                    "SW_MACHINE_NAME_INVALID",
                    format!("{slug:?} conflicts with the requested provider"),
                ));
            }
            let prov = if existing.provider_instance.is_empty() {
                machine_provider(&existing.raw).to_owned()
            } else {
                existing.provider_instance.clone()
            };
            let rate = match_provider_row(&providers, &existing.raw)
                .map(|p| provider_hourly_rate_known(p).0)
                .unwrap_or(0.0);
            if existing.observed == "running" {
                return Ok((existing.machine, prov, rate, None, false));
            }
            let args = Value::Object(existing.intent_args());
            let (op, _) = submit_and_follow_json(
                ctx,
                client,
                sw_names::MACHINE_START_V1,
                &args,
                key,
                no_wait,
            )?;
            return Ok((existing.machine, prov, rate, Some(op.id), !op.terminal));
        }
        Err(e) if e.code == "SW_MACHINE_NOT_FOUND" => {}
        Err(e) => return Err(e),
    }

    let (prov, rate) = if let Some(pref) = requested {
        match machines::select_provider(&providers, pref)? {
            Some(row) => {
                let id = row.get("instance").and_then(Value::as_str).unwrap_or(pref);
                if prefix
                    .is_some_and(|q| q != id && row.get("kind").and_then(Value::as_str) != Some(q))
                {
                    return Err(CliError::new(
                        "SW_MACHINE_NAME_INVALID",
                        format!("{slug:?} conflicts with the requested provider"),
                    ));
                }
                (id.to_owned(), provider_hourly_rate_known(row).0)
            }
            None if !providers.is_empty() && pref != "local" => {
                return Err(CliError::new(
                    "SW_UP_PROVIDER_NOT_FOUND",
                    format!("requested provider {pref:?} is not configured in swd"),
                )
                .with_hint("Run `sw provider list` or pass `--provider <instance>`."));
            }
            None => (pref.to_owned(), 0.0),
        }
    } else if let Some(first) = providers.first() {
        (
            first
                .get("instance")
                .and_then(Value::as_str)
                .unwrap_or("local")
                .to_owned(),
            provider_hourly_rate_known(first).0,
        )
    } else {
        ("local".to_owned(), 0.0)
    };

    let machine_ref = if prov != "local" || prefix.is_some() {
        format!("{prov}/{name}")
    } else {
        name.to_owned()
    };
    let mut create_args = json!({ "machine": machine_ref });
    if prov != "local" {
        create_args["instance"] = json!(prov);
    }
    let (op, _) = submit_and_follow_json(
        ctx,
        client,
        sw_names::MACHINE_CREATE_V1,
        &create_args,
        key,
        no_wait,
    )?;
    Ok((machine_ref, prov, rate, Some(op.id), !op.terminal))
}

pub(crate) fn format_cost_banner(provider: &str, rate: f64, cli_name: &str) -> String {
    let cli = if cli_name.is_empty() { "sw" } else { cli_name };
    let prov = if provider.is_empty() {
        "local"
    } else {
        provider
    };
    format!("[{prov} · ${rate:.2}/hr · stop: {cli} down]")
}

pub(crate) fn parse_manifest_service_names(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("[services.")
            && let Some(name) = rest.strip_suffix(']')
            && !name.is_empty()
            && !name.contains('.')
        {
            out.push(name.to_owned());
        }
    }
    out.sort();
    out.dedup();
    out
}

pub(crate) fn parse_manifest_provider(raw: &str) -> Option<String> {
    parse_manifest_ws_field(raw, "provider")
}

pub(crate) fn parse_manifest_workdir(raw: &str) -> Option<String> {
    parse_manifest_ws_field(raw, "workdir")
        .or_else(|| parse_manifest_ws_field(raw, "guest_dir"))
        .or_else(|| parse_manifest_ws_field(raw, "root"))
}

fn parse_manifest_ws_field(raw: &str, field: &str) -> Option<String> {
    let mut in_ws = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_ws = trimmed == "[workspace]";
            continue;
        }
        if in_ws
            && let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == field
        {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}
