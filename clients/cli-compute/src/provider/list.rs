//! `provider list`, `status`, `inspect`, `health`, and `test`.

use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{
    open_daemon, read_view, refresh_arg, submit_intent_cmd, unwrap_view_row, write_line,
    write_structured,
};
use crate::provider::format::{
    enrich_with_local_benchmark, format_data_locality, format_provider_billing,
    format_provider_economics, format_provider_memory,
};

pub(crate) const VIEW_PROVIDERS: &str = "providers";

pub(crate) fn list_command() -> Command {
    Command::new("list")
        .visible_alias("ls")
        .about("List configured compute providers with health, capacity, pricing, and live quotas")
        .arg(refresh_arg(
            "Ask swd to re-observe providers now and wait for that read",
        ))
        .arg(
            Arg::new("include-previous")
                .long("include-previous")
                .action(ArgAction::SetTrue)
                .help("Include each row's previous observation snapshot in structured output"),
        )
}

pub(crate) fn status_command() -> Command {
    Command::new("status")
        .about("Show health and capacity status for one or all providers")
        .arg(Arg::new("instance").value_name("INSTANCE"))
        .arg(refresh_arg("Ask swd to re-observe providers first"))
}

pub(crate) fn inspect_command() -> Command {
    Command::new("inspect")
        .about("Inspect one configured provider instance")
        .arg(Arg::new("instance").required(true).value_name("INSTANCE"))
        .arg(refresh_arg("Ask swd to re-observe providers first"))
}

pub(crate) fn health_command() -> Command {
    Command::new("health")
        .about("Check live health of configured providers")
        .arg(Arg::new("instance").value_name("INSTANCE"))
        .arg(refresh_arg("Ask swd to re-observe providers first"))
}

pub(crate) fn test_command() -> Command {
    Command::new("test")
        .about("Run a live observation check against one or all providers")
        .arg(Arg::new("instance").value_name("INSTANCE"))
}

pub(crate) fn cmd_list(
    ctx: &mut CliCtx<'_>,
    refresh: bool,
    include_previous: bool,
) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let view = read_view(&client, VIEW_PROVIDERS, refresh, HashMap::new())?;
    if ctx.opts.format.is_structured() {
        let rows = strip_previous_rows(&view.rows, include_previous);
        let payload = json!({
            "contract_version": sw_client_cli_core::error::CONTRACT_VERSION,
            "view": VIEW_PROVIDERS,
            "cursor": view.cursor,
            "rows": rows,
            "cached": view.cached,
        });
        return write_structured(ctx, &payload);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    let bench_dir = default_benchmark_dir(&ctx.daemon.state_dir);
    let mut buf = Vec::new();
    render_providers_view_table(&mut buf, &view.rows, Some(&bench_dir), ctx.opts.no_color)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
    ctx.io
        .stdout
        .write_all(&buf)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

pub(crate) fn cmd_status(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub.get_one::<String>("instance").map(String::as_str);
    let refresh = sub.get_flag("refresh");
    let client = open_daemon(ctx)?;
    let view = read_view(&client, VIEW_PROVIDERS, refresh, HashMap::new())?;
    let rows = filter_provider_rows(&view.rows, target)?;
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &rows);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    let bench_dir = default_benchmark_dir(&ctx.daemon.state_dir);
    let mut buf = Vec::new();
    render_providers_view_table(&mut buf, &rows, Some(&bench_dir), ctx.opts.no_color)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
    ctx.io
        .stdout
        .write_all(&buf)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

pub(crate) fn cmd_inspect(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("instance")
        .map(String::as_str)
        .unwrap_or("");
    let client = open_daemon(ctx)?;
    let view = read_view(
        &client,
        VIEW_PROVIDERS,
        sub.get_flag("refresh"),
        HashMap::new(),
    )?;
    let matches = filter_provider_rows(&view.rows, Some(target))?;
    let row = matches.first().ok_or_else(|| {
        CliError::new(
            "SW_PROVIDER_NOT_FOUND",
            format!("provider instance {target:?} was not found"),
        )
    })?;
    let cur = unwrap_view_row(row);
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, cur);
    }
    let instance = cur
        .get("instance")
        .and_then(Value::as_str)
        .unwrap_or(target);
    let kind = cur.get("kind").and_then(Value::as_str).unwrap_or("-");
    let health = cur.get("health").and_then(Value::as_str).unwrap_or("-");
    let primary = cur.get("primary").and_then(Value::as_bool).unwrap_or(false);
    let locality = format_data_locality(cur.get("data_locality"));
    let memory = format_provider_memory(cur.get("capacity"));
    let billing = format_provider_billing(cur.get("economics"));
    let econ = format_provider_economics(cur);
    let out = format!(
        "instance: {instance}\nkind: {kind}\nprimary: {primary}\nhealth: {health}\nlocality: {locality}\nmemory: {memory}\nbilling: {billing}\neconomics: {econ}"
    );
    write_line(&mut *ctx.io.stdout, out)
}

pub(crate) fn cmd_health(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub.get_one::<String>("instance").map(String::as_str);
    let client = open_daemon(ctx)?;
    let view = read_view(
        &client,
        VIEW_PROVIDERS,
        sub.get_flag("refresh"),
        HashMap::new(),
    )?;
    let rows = filter_provider_rows(&view.rows, target)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|raw| {
            let cur = unwrap_view_row(raw);
            json!({
                "instance": cur.get("instance").and_then(Value::as_str).unwrap_or(""),
                "kind": cur.get("kind").and_then(Value::as_str).unwrap_or(""),
                "health": cur.get("health").and_then(Value::as_str).unwrap_or("unknown"),
                "detail": cur.get("detail").and_then(Value::as_str).unwrap_or(""),
            })
        })
        .collect();
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &items);
    }
    if items.is_empty() {
        return write_line(&mut *ctx.io.stdout, "no providers configured");
    }
    let mut table = HumanTable::new(ctx.opts.no_color, ["INSTANCE", "KIND", "HEALTH", "DETAIL"]);
    for item in &items {
        table.add_row([
            item["instance"].as_str().unwrap_or(""),
            item["kind"].as_str().unwrap_or(""),
            item["health"].as_str().unwrap_or("unknown"),
            item["detail"].as_str().unwrap_or("-"),
        ]);
    }
    table
        .render(&mut *ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

pub(crate) fn cmd_test(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let mut args = serde_json::Map::new();
    if let Some(inst) = sub.get_one::<String>("instance") {
        args.insert("instance".to_owned(), json!(inst));
    }
    let op = submit_intent_cmd(
        ctx,
        sw_names::PROVIDERS_OBSERVE_V1,
        &Value::Object(args),
        None,
        false,
        None,
    )?;
    crate::helpers::render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("provider test succeeded ({})", op.id),
        )
    })
}

fn filter_provider_rows(rows: &[Value], target: Option<&str>) -> CliResult<Vec<Value>> {
    let Some(t) = target.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(rows.to_vec());
    };
    let filtered: Vec<Value> = rows
        .iter()
        .filter(|raw| {
            let cur = unwrap_view_row(raw);
            cur.get("instance").and_then(Value::as_str) == Some(t)
        })
        .cloned()
        .collect();
    if filtered.is_empty() {
        return Err(CliError::new(
            "SW_PROVIDER_NOT_FOUND",
            format!("provider instance {t:?} was not found"),
        ));
    }
    Ok(filtered)
}

fn strip_previous_rows(rows: &[Value], include_previous: bool) -> Vec<Value> {
    if include_previous {
        return rows.to_vec();
    }
    rows.iter()
        .map(|row| match row {
            Value::Object(map) if map.contains_key("previous") => {
                let mut filtered = map.clone();
                filtered.remove("previous");
                Value::Object(filtered)
            }
            other => other.clone(),
        })
        .collect()
}

fn default_benchmark_dir(state_dir: &Path) -> std::path::PathBuf {
    state_dir.join("benchmarks")
}

#[derive(Debug, Clone)]
struct DisplayRow {
    raw: Value,
    owner: String,
    source: String,
    owner_freshness: String,
    reachable: Option<bool>,
}

/// Renders the `providers` View rows as an aligned terminal table matching Go `provider_economics.go`.
pub fn render_providers_view_table(
    w: &mut dyn Write,
    rows: &[Value],
    bench_dir: Option<&Path>,
    no_color: bool,
) -> std::io::Result<()> {
    let mut entries = Vec::with_capacity(rows.len());
    let mut owners = BTreeSet::new();
    for raw in rows {
        let cur = unwrap_view_row(raw);
        if cur.is_null() {
            continue;
        }
        let owner = raw
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if !owner.is_empty() {
            owners.insert(owner.clone());
        }
        let source = raw
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let owner_freshness = raw
            .get("owner_freshness")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let reachable = raw.get("reachable").and_then(Value::as_bool);
        let mut cur_cloned = cur.clone();
        if let Some(dir) = bench_dir
            && !source.contains('/')
        {
            enrich_with_local_benchmark(&mut cur_cloned, dir);
        }
        entries.push(DisplayRow {
            raw: cur_cloned,
            owner,
            source,
            owner_freshness,
            reachable,
        });
    }
    if entries.is_empty() {
        return writeln!(w, "no providers configured");
    }
    let multi_owner = owners.len() > 1;
    entries.sort_by(|a, b| {
        let ar = a.source.contains('/');
        let br = b.source.contains('/');
        let ap = a
            .raw
            .get("primary")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let bp = b
            .raw
            .get("primary")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ai = a.raw.get("instance").and_then(Value::as_str).unwrap_or("");
        let bi = b.raw.get("instance").and_then(Value::as_str).unwrap_or("");
        ar.cmp(&br)
            .then_with(|| (!ap).cmp(&(!bp)))
            .then_with(|| a.owner.cmp(&b.owner))
            .then_with(|| ai.cmp(bi))
    });
    let mut table = if multi_owner {
        HumanTable::new(
            no_color,
            [
                "INSTANCE",
                "OWNER",
                "KIND",
                "HEALTH",
                "LOCALITY",
                "MEMORY",
                "BILLING",
                "ECONOMICS",
            ],
        )
    } else {
        HumanTable::new(
            no_color,
            [
                "INSTANCE",
                "KIND",
                "HEALTH",
                "LOCALITY",
                "MEMORY",
                "BILLING",
                "ECONOMICS",
            ],
        )
    };
    for entry in &entries {
        let row = &entry.raw;
        let remote = entry.source.contains('/');
        let mut instance = row
            .get("instance")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if !remote && row.get("primary").and_then(Value::as_bool).unwrap_or(false) {
            instance.push('*');
        }
        let kind = row.get("kind").and_then(Value::as_str).unwrap_or("");
        let mut health = row
            .get("health")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if remote {
            if entry.reachable == Some(false) {
                health = "unavailable".to_owned();
            } else if entry.owner_freshness == "stale"
                && matches!(health.as_str(), "ok" | "partial")
            {
                health = "stale".to_owned();
            }
        }
        let locality = format_data_locality(row.get("data_locality"));
        let memory = format_provider_memory(row.get("capacity"));
        let billing = format_provider_billing(row.get("economics"));
        let economics = format_provider_economics(row);
        if multi_owner {
            let owner = if remote {
                if entry.owner.is_empty() {
                    entry
                        .source
                        .split_once('/')
                        .map_or(entry.source.as_str(), |(o, _)| o)
                } else {
                    entry.owner.as_str()
                }
            } else {
                "local"
            };
            table.add_row([
                instance.as_str(),
                owner,
                kind,
                health.as_str(),
                locality.as_str(),
                memory.as_str(),
                billing.as_str(),
                economics.as_str(),
            ]);
        } else {
            table.add_row([
                instance.as_str(),
                kind,
                health.as_str(),
                locality.as_str(),
                memory.as_str(),
                billing.as_str(),
                economics.as_str(),
            ]);
        }
    }
    table.render(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_providers_view_table_formats_single_and_multi_owner() {
        let rows = vec![
            json!({
                "current": {
                    "instance": "local",
                    "kind": "docker",
                    "health": "ok",
                    "primary": true,
                    "data_locality": {"residency": "local"},
                    "capacity": {"known": true, "memory_mib": 16384, "reserved_mib": 4096},
                    "economics": {"billing_model": "local_free"}
                }
            }),
            json!({
                "current": {
                    "instance": "boat",
                    "kind": "boat",
                    "health": "ok",
                    "data_locality": {"residency": "eu", "region": "fra1"},
                    "capacity": {"known": false, "memory_mib": 0, "reserved_mib": 0},
                    "economics": {
                        "billing_model": "included_pool",
                        "tiers": [{"size": "default", "running_usd_per_hour": 0.25}],
                        "allowance": {"included_remaining_usd": 10.0, "included_total_usd": 20.0},
                        "quotas": {"active_sandboxes": {"used": 1, "limit": 8}, "starts_day": {"used": 3, "limit": 200}}
                    }
                }
            }),
        ];
        let mut buf = Vec::new();
        render_providers_view_table(&mut buf, &rows, None, true).expect("render");
        let text = String::from_utf8(buf).expect("utf8");
        assert!(text.contains("INSTANCE"));
        assert!(text.contains("local*"));
        assert!(text.contains("12288/16384 MiB"));
        assert!(text.contains("$0.000/h"));
        assert!(text.contains("eu (fra1)"));
        assert!(text.contains("$10.00/$20.00 pool"));
        assert!(text.contains("1/8 running"));
        assert!(text.contains("3/200 starts/24h"));
    }

    #[test]
    fn list_structured_output_omits_previous_by_default_and_preserves_with_flag() {
        let rows = vec![json!({
            "key": "boat",
            "current": {"instance": "boat", "health": "ok"},
            "previous": {"instance": "boat", "health": "stale"}
        })];

        let default_matches = list_command().get_matches_from(["list"]);
        assert!(!default_matches.get_flag("include-previous"));
        let stripped = strip_previous_rows(&rows, default_matches.get_flag("include-previous"));
        let stripped_json = serde_json::to_string(&stripped).expect("serialize stripped");
        let parsed_stripped: Value = serde_json::from_str(&stripped_json).expect("parse stripped");
        assert!(parsed_stripped[0].get("previous").is_none());
        assert_eq!(parsed_stripped[0]["current"]["instance"], "boat");

        let include_matches = list_command().get_matches_from(["list", "--include-previous"]);
        assert!(include_matches.get_flag("include-previous"));
        let kept = strip_previous_rows(&rows, include_matches.get_flag("include-previous"));
        let kept_json = serde_json::to_string(&kept).expect("serialize kept");
        let parsed_kept: Value = serde_json::from_str(&kept_json).expect("parse kept");
        assert_eq!(parsed_kept[0]["previous"]["health"], "stale");
    }
}
