//! Fleet table rendering, ownership unaccounted lookup, and host-scoped resolution.

use std::collections::{HashMap, HashSet};

use serde_json::Value;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::shorthand::parse_machine_ref;
use sw_client_cli_core::table::HumanTable;
use sw_client_core::{HostClock as _, SystemClock};

use crate::helpers::{ResolvedMachine, read_view, unwrap_view_row, write_line};

pub(crate) fn read_unaccounted(client: &DaemonClient) -> CliResult<HashSet<String>> {
    let mut out = HashSet::new();
    match read_view(client, "ownership", false, HashMap::new()) {
        Ok(own_view) => {
            for raw in &own_view.rows {
                let cur = unwrap_view_row(raw);
                if cur.get("standing").and_then(Value::as_str) == Some("unaccounted")
                    && let Some(res) = cur.get("resource").and_then(Value::as_str)
                {
                    out.insert(res.to_owned());
                }
            }
            Ok(out)
        }
        Err(err) if matches!(&*err.code, "SW_VIEW_UNKNOWN" | "SW_DAEMON_NOT_FOUND") => Ok(out),
        Err(err) => Err(err),
    }
}

pub(crate) fn local_host_name(ctx: &CliCtx<'_>) -> String {
    let opts = sw_client_cli_core::config::Options {
        explicit_path: ctx.opts.config_path.as_deref(),
        global_path: None,
        home_dir: None,
        role: Some(ctx.opts.role),
        lookup_env: None,
    };
    if let Ok(cfg) = sw_client_cli_core::config::load(&opts) {
        let name = cfg.fleet.local_name.trim();
        if !name.is_empty() {
            return name.to_owned();
        }
    }
    if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let short = raw.trim().split('.').next().unwrap_or("");
        if !short.is_empty() {
            return short.to_owned();
        }
    }
    std::env::var("HOSTNAME")
        .ok()
        .map(|h| h.trim().split('.').next().unwrap_or("").to_owned())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "local".to_owned())
}

fn short_daemon_id(id: &str) -> String {
    if id.len() <= 6 {
        id.to_owned()
    } else {
        id[id.len() - 6..].to_ascii_lowercase()
    }
}

pub(crate) fn row_source(raw: &Value) -> String {
    let cur = unwrap_view_row(raw);
    raw.get("source")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| cur.get("provider_instance").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_owned()
}

pub(crate) fn source_host_name(
    rows: &[Value],
    source: &str,
    peer_names: &HashMap<String, String>,
    local_name: &str,
) -> String {
    for raw in rows {
        if row_source(raw) == source {
            let cur = unwrap_view_row(raw);
            if let Some(h) = cur
                .get("host")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                return h.to_owned();
            }
        }
    }
    if let Some((origin, _)) = source.split_once('/') {
        if let Some(name) = peer_names.get(origin) {
            return name.clone();
        }
        short_daemon_id(origin)
    } else {
        local_name.to_owned()
    }
}

fn format_last_seen(raw: &Value) -> String {
    let Some(ts_str) = raw
        .get("last_seen")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return "-".to_owned();
    };
    let Ok(ts) = ts_str.parse::<jiff::Timestamp>() else {
        return "-".to_owned();
    };
    let now_ms = SystemClock.now_ms();
    let secs = ((now_ms - ts.as_millisecond()) / 1000).max(0);
    let mut age = if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m{}s ago", secs / 60, secs % 60)
    } else {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        format!("{h}h{m}m{s}s ago")
    };
    if let Some(fresh) = raw
        .get("owner_freshness")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && *s != "current")
    {
        age.push_str(" (");
        age.push_str(fresh);
        age.push(')');
    }
    age
}

pub(crate) fn render_fleet_table(
    ctx: &mut CliCtx<'_>,
    rows: &[Value],
    first_page: &Value,
    unaccounted: &HashSet<String>,
    self_daemon: Option<&str>,
    peer_names: &HashMap<String, String>,
    local_name: &str,
) -> CliResult<()> {
    let mut order: Vec<String> = Vec::new();
    if let Some(cov) = first_page.get("coverage").and_then(Value::as_array) {
        for entry in cov {
            if let Some(src) = entry.get("source").and_then(Value::as_str)
                && !src.is_empty()
                && !src.starts_with("dmn_")
                && !order.iter().any(|s| s == src)
            {
                order.push(src.to_owned());
            }
        }
    }
    for raw in rows {
        let src = row_source(raw);
        if !order.iter().any(|s| s == &src) {
            order.push(src);
        }
    }
    order.sort_by_key(|src| {
        (
            src.contains('/'),
            source_host_name(rows, src, peer_names, local_name),
        )
    });

    for (idx, src) in order.iter().enumerate() {
        let group: Vec<&Value> = rows.iter().filter(|r| row_source(r) == *src).collect();
        if group.is_empty() {
            continue;
        }
        if idx > 0 {
            write_line(&mut *ctx.io.stdout, "")?;
        }
        let is_local = !src.contains('/');
        let host = source_host_name(rows, src, peer_names, local_name);
        let mut label = host.clone();
        if is_local {
            label.push_str(" (this host)");
        }
        let mut providers: Vec<String> = Vec::new();
        let (mut running, mut stopped) = (0usize, 0usize);
        for raw in &group {
            let cur = unwrap_view_row(raw);
            let prov = cur
                .get("fleet")
                .and_then(|f| f.get("provider"))
                .and_then(Value::as_str)
                .or_else(|| cur.get("provider").and_then(Value::as_str))
                .unwrap_or("");
            if !prov.is_empty() && !providers.iter().any(|p| p == prov) {
                providers.push(prov.to_owned());
            }
            let st = cur
                .get("observed")
                .and_then(Value::as_str)
                .or_else(|| {
                    cur.get("fleet")
                        .and_then(|f| f.get("state"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("");
            match st {
                "running" => running += 1,
                "stopped" => stopped += 1,
                _ => {}
            }
        }
        providers.sort();
        let mut details = Vec::new();
        if !providers.is_empty() {
            details.push(providers.join("+"));
        }
        details.push(format!("{running} running, {stopped} stopped"));
        write_line(
            &mut *ctx.io.stdout,
            format!("{label}: {}", details.join(", ")),
        )?;

        let mut table = HumanTable::new(
            ctx.opts.no_color,
            [
                "MACHINE",
                "PROVIDER",
                "STATE",
                "IDLE",
                "FORGE",
                "TITLE",
                "OWNER",
                "LAST SEEN",
            ],
        );
        for raw in group {
            let cur = unwrap_view_row(raw);
            let machine = cur.get("machine").and_then(Value::as_str).unwrap_or("-");
            let fleet = cur.get("fleet");
            let name = fleet
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(machine);
            let display_name = name.to_owned();
            let provider = fleet
                .and_then(|f| f.get("provider"))
                .and_then(Value::as_str)
                .or_else(|| cur.get("provider").and_then(Value::as_str))
                .unwrap_or("");
            let base_state = cur
                .get("observed")
                .and_then(Value::as_str)
                .or_else(|| fleet.and_then(|f| f.get("state")).and_then(Value::as_str))
                .unwrap_or("unknown");
            let is_unaccounted = unaccounted.contains(machine);
            let state = if is_unaccounted {
                format!("{base_state} (unaccounted)")
            } else {
                base_state.to_owned()
            };
            let idle = fleet
                .and_then(|f| f.get("idle"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let sw_ver = fleet
                .and_then(|f| f.get("sw_version"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| cur.get("guestd_version").and_then(Value::as_str))
                .unwrap_or("");
            let title = fleet
                .and_then(|f| f.get("title"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let owner_raw = raw.get("owner").and_then(Value::as_str).unwrap_or("");
            let owner_label = if is_unaccounted {
                "unaccounted".to_owned()
            } else if owner_raw.is_empty() || self_daemon == Some(owner_raw) {
                "this daemon".to_owned()
            } else if let Some(peer_name) = peer_names.get(owner_raw) {
                peer_name.clone()
            } else if !is_local && !host.is_empty() {
                host.clone()
            } else {
                short_daemon_id(owner_raw)
            };
            let last_seen = format_last_seen(raw);
            table.add_row([
                display_name.as_str(),
                provider,
                state.as_str(),
                idle,
                sw_ver,
                title,
                owner_label.as_str(),
                last_seen.as_str(),
            ]);
        }
        table
            .render(&mut *ctx.io.stdout)
            .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
    }
    Ok(())
}

pub(crate) fn resolve_machine_for_fleet(
    client: &DaemonClient,
    target: &str,
    host_filter: Option<&str>,
    local_name: &str,
) -> CliResult<(ResolvedMachine, String)> {
    let view = read_view(client, "machines", false, HashMap::new())?;
    let host_want = host_filter.map(str::trim).filter(|s| !s.is_empty());
    let mut known_host = false;
    let mut found: Vec<(ResolvedMachine, String)> = Vec::new();
    let trimmed = target.trim();
    let (want_inst, want_bare) = match trimmed.split_once('/') {
        Some((inst, rest)) => (Some(inst), parse_machine_ref(rest)),
        None => (None, parse_machine_ref(trimmed)),
    };
    let empty_peers = HashMap::new();
    for raw in &view.rows {
        let Some(m) = ResolvedMachine::from_view_row(raw) else {
            continue;
        };
        let src = row_source(raw);
        let row_host = source_host_name(&view.rows, &src, &empty_peers, local_name);
        if let Some(h) = host_want
            && row_host != h
        {
            continue;
        }
        known_host = true;
        let matches = m.machine == trimmed
            || match want_inst {
                Some(inst) => {
                    m.provider_instance == inst && m.name.eq_ignore_ascii_case(&want_bare)
                }
                None => {
                    m.name.eq_ignore_ascii_case(&want_bare)
                        || m.machine.eq_ignore_ascii_case(trimmed)
                }
            };
        if matches {
            found.push((m, row_host));
        }
    }
    if let Some(h) = host_want
        && !known_host
    {
        return Err(CliError::new(
            "SW_FLEET_HOST_INVALID",
            format!("{h} is not a host in the daemon's machines View"),
        )
        .with_hint("`sw fleet` lists the hosts: this one and every enrolled daemon's."));
    }
    if found.is_empty() {
        return Err(CliError::new(
            "SW_RESOURCE_UNKNOWN",
            format!("the machines View has no machine {trimmed}"),
        )
        .with_hint("`sw fleet` lists the machines the daemon reads."));
    }
    if found.len() > 1 {
        let names: Vec<String> = found
            .iter()
            .map(|(m, h)| format!("{} on {h}", m.machine))
            .collect();
        return Err(CliError::new(
            "SW_MACHINE_AMBIGUOUS",
            format!("{trimmed} names {}", names.join(" and ")),
        )
        .with_hint("Name the host with --host, or the machine as provider/name."));
    }
    Ok(found.remove(0))
}
