//! `sw provider allowance`.

use std::collections::HashMap;

use clap::{Arg, ArgMatches, Command};
use serde::Serialize;
use serde_json::Value;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{
    open_daemon, read_view, refresh_arg, unwrap_view_row, write_line, write_structured,
};
use crate::provider::format::provider_hourly_rate_known;
use crate::provider::list::VIEW_PROVIDERS;

#[derive(Debug, Clone, Serialize)]
struct AllowanceRow {
    instance: String,
    kind: String,
    billing_model: String,
    rate_usd_per_hour: f64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    rate_unknown: bool,
    max_lease_hours: f64,
    shards: usize,
    estimated_run_cost_usd: f64,
    active_reservations: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowance_remaining_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowance_limit_usd: Option<f64>,
}

pub(crate) fn command() -> Command {
    Command::new("allowance")
        .about("Inspect ComputeAllowance (rate x max_lease_hours x shards), active reservations, and quotas")
        .arg(
            Arg::new("shards")
                .long("shards")
                .value_parser(clap::value_parser!(usize))
                .default_value("1")
                .help("Shard count used for rate x max_lease_hours x shards estimate"),
        )
        .arg(
            Arg::new("max-lease-hours")
                .long("max-lease-hours")
                .value_parser(clap::value_parser!(f64))
                .default_value("0.25")
                .help("Maximum lease duration in hours (default: 0.25 = 15m)"),
        )
        .arg(refresh_arg("Ask swd to refresh provider economics first"))
}

pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let shards = sub.get_one::<usize>("shards").copied().unwrap_or(1);
    let max_lease_hours = sub
        .get_one::<f64>("max-lease-hours")
        .copied()
        .unwrap_or(0.25);
    if !(1..=64).contains(&shards) {
        return Err(CliError::new(
            "SW_USAGE",
            "--shards must be between 1 and 64",
        ));
    }
    if !max_lease_hours.is_finite() || max_lease_hours <= 0.0 {
        return Err(CliError::new(
            "SW_USAGE",
            "--max-lease-hours must be positive",
        ));
    }
    let client = open_daemon(ctx)?;
    let view = read_view(
        &client,
        VIEW_PROVIDERS,
        sub.get_flag("refresh"),
        HashMap::new(),
    )?;
    let mut rows = Vec::with_capacity(view.rows.len());
    for raw in &view.rows {
        let cur = unwrap_view_row(raw);
        let instance = cur
            .get("instance")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if instance.is_empty() {
            continue;
        }
        let kind = cur
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let (rate, known) = provider_hourly_rate_known(cur);
        let billing_model = cur
            .get("economics")
            .and_then(|e| e.get("billing_model"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("-")
            .to_owned();
        let active_reservations = cur
            .get("economics")
            .and_then(|e| e.get("quotas"))
            .and_then(|q| q.get("active_sandboxes"))
            .and_then(|a| a.get("used"))
            .and_then(Value::as_i64)
            .or_else(|| cur.get("resources").and_then(Value::as_i64))
            .unwrap_or(0);
        let allowance_remaining_usd = cur
            .get("economics")
            .and_then(|e| e.get("allowance"))
            .and_then(|a| a.get("included_remaining_usd"))
            .and_then(Value::as_f64);
        let allowance_limit_usd = cur
            .get("economics")
            .and_then(|e| e.get("allowance"))
            .and_then(|a| a.get("included_total_usd"))
            .and_then(Value::as_f64);
        rows.push(AllowanceRow {
            instance,
            kind,
            billing_model,
            rate_usd_per_hour: rate,
            rate_unknown: !known,
            max_lease_hours,
            shards,
            estimated_run_cost_usd: rate * max_lease_hours * (shards as f64),
            active_reservations,
            allowance_remaining_usd,
            allowance_limit_usd,
        });
    }
    rows.sort_by(|a, b| a.instance.cmp(&b.instance));
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &rows);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    if rows.is_empty() {
        return write_line(&mut *ctx.io.stdout, "no providers configured");
    }
    let mut table = HumanTable::new(
        ctx.opts.no_color,
        [
            "INSTANCE",
            "BILLING",
            "RATE/HR",
            "EST_RUN(rate*lease*shards)",
            "ACTIVE",
            "ALLOWANCE",
        ],
    );
    for r in &rows {
        let allow = match (r.allowance_remaining_usd, r.allowance_limit_usd) {
            (Some(rem), Some(lim)) => format!("${rem:.2}/${lim:.2}"),
            (Some(rem), None) => format!("${rem:.2} left"),
            (None, _) if r.billing_model == "local_free" => "unlimited (local_free)".to_owned(),
            _ => "-".to_owned(),
        };
        let (rate_cell, est_cell) = if r.rate_unknown {
            ("unknown".to_owned(), "unknown".to_owned())
        } else {
            (
                format!("${:.3}/hr", r.rate_usd_per_hour),
                format!(
                    "${:.3} ({:.2}h x {})",
                    r.estimated_run_cost_usd, r.max_lease_hours, r.shards
                ),
            )
        };
        table.add_row([
            r.instance.as_str(),
            r.billing_model.as_str(),
            rate_cell.as_str(),
            est_cell.as_str(),
            &r.active_reservations.to_string(),
            allow.as_str(),
        ]);
    }
    table
        .render(&mut *ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}
