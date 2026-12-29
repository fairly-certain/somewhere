//! `sw vpn status`: reads `sw://views/vpn` and formats profiles, placement, and external state.

use clap::ArgMatches;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::encode;

use crate::helpers::{flag_bool, observe_view, write_line};
use crate::vpn_multi::{VpnProfileRow, render_vpn_profile_table};

#[derive(Debug, Clone, Deserialize, Serialize)]
struct VpnExternalProbe {
    target: String,
    reachable: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    error: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct VpnExternalStatus {
    state: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    targets: Vec<VpnExternalProbe>,
}

#[derive(Debug, Clone, Serialize)]
struct VpnStatusOutput {
    #[serde(skip_serializing_if = "String::is_empty")]
    mode: String,
    state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    gateway_placement: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    external: Option<VpnExternalStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    profiles: Vec<VpnProfileRow>,
}

/// Dispatches `sw vpn status`.
pub(crate) fn dispatch_status(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let doc = observe_view(ctx, "vpn", flag_bool(sub, "refresh"), &[])?;
    let mut out = VpnStatusOutput {
        mode: String::new(),
        state: "unconfigured".to_owned(),
        gateway_placement: String::new(),
        external: None,
        profiles: Vec::new(),
    };
    for row in &doc.rows {
        let entry = row.get("current").unwrap_or(row);
        let Some(kind) = entry.get("kind").and_then(Value::as_str) else {
            continue;
        };
        if kind == "placement" {
            if let Some(p) = entry.get("placement") {
                if let Some(m) = p.get("mode").and_then(Value::as_str) {
                    out.mode = m.to_owned();
                }
                if let Some(gw) = p
                    .get("gateway_placement")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    out.gateway_placement = gw.to_owned();
                }
                if let Some(ext) = p.get("external")
                    && let Ok(parsed) = serde_json::from_value::<VpnExternalStatus>(ext.clone())
                {
                    out.external = Some(parsed);
                }
            }
        } else if kind == "gateway_split_dns" {
            if let Some(gw) = entry
                .pointer("/gateway_split_dns/placement")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out.gateway_placement = gw.to_owned();
            }
        } else if kind.starts_with("profile:")
            && let Some(prof_val) = entry.get("profile")
        {
            let prof: VpnProfileRow = serde_json::from_value(prof_val.clone())
                .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", format!("decode {kind}: {e}")))?;
            out.profiles.push(prof);
        }
    }
    if out.mode == "external"
        && let Some(ext) = out.external.as_ref().filter(|e| !e.state.is_empty())
    {
        out.state = ext.state.clone();
    } else if !out.profiles.is_empty() {
        out.state = if out
            .profiles
            .iter()
            .any(|p| p.state.eq_ignore_ascii_case("connected"))
        {
            "connected".to_owned()
        } else {
            "configured".to_owned()
        };
    }
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &out);
    }
    if !out.gateway_placement.is_empty() {
        write_line(
            ctx.io.stdout,
            &format!("Split-Tunnel Gateway: {}", out.gateway_placement),
        )?;
    }
    if out.mode == "external" {
        let ext_state = if out.state.is_empty() {
            "unconfigured"
        } else {
            &out.state
        };
        write_line(ctx.io.stdout, &format!("vpn: external ({ext_state})"))?;
        if let Some(ref ext) = out.external {
            for t in &ext.targets {
                let status = if t.reachable {
                    "reachable".to_owned()
                } else if t.error.is_empty() {
                    "unreachable".to_owned()
                } else {
                    format!("unreachable ({})", t.error)
                };
                write_line(ctx.io.stdout, &format!("  - {}: {status}", t.target))?;
            }
        }
        if !out.profiles.is_empty() {
            render_vpn_profile_table(ctx.io.stdout, ctx.opts.no_color, &out.profiles)?;
        }
        return Ok(());
    }
    if !out.profiles.is_empty() {
        return render_vpn_profile_table(ctx.io.stdout, ctx.opts.no_color, &out.profiles);
    }
    write_line(
        ctx.io.stdout,
        "vpn: unconfigured (no VPN profiles configured)",
    )?;
    write_line(
        ctx.io.stdout,
        "hint: import a VPN profile with `sw vpn import <path>` or discover local configs with `sw vpn discover`.",
    )
}
