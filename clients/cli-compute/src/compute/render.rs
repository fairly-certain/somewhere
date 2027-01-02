//! Human-readable table rendering for `sw compute brief`.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use sw_client_cli_core::table::HumanTable;

use super::{BriefPool, BriefProfile, ComputeBrief, WorkloadManifest};

const STRATEGY_SYNC: &str = "sync";

/// Renders the human-readable `sw compute brief` output matching Go `renderComputeBriefTable`.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors Go renderComputeBriefTable directly for 1:1 output parity"
)]
pub fn render_compute_brief_table(
    w: &mut dyn Write,
    cursor: &str,
    briefs: &[ComputeBrief],
    manifest_path: Option<&Path>,
    manifest: Option<&WorkloadManifest>,
    manifest_err: Option<&str>,
    ctx_name: &str,
    unbound_non_default: bool,
    no_color: bool,
) -> std::io::Result<()> {
    render_compute_brief_table_with_source(
        w,
        cursor,
        briefs,
        manifest_path,
        manifest,
        manifest_err,
        ctx_name,
        None,
        unbound_non_default,
        no_color,
    )
}

/// Renders `sw compute brief` including the context binding source when known.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors Go renderComputeBriefTable directly for 1:1 output parity"
)]
pub fn render_compute_brief_table_with_source(
    w: &mut dyn Write,
    cursor: &str,
    briefs: &[ComputeBrief],
    manifest_path: Option<&Path>,
    manifest: Option<&WorkloadManifest>,
    manifest_err: Option<&str>,
    ctx_name: &str,
    ctx_source: Option<&str>,
    unbound_non_default: bool,
    no_color: bool,
) -> std::io::Result<()> {
    let ctx_label = ctx_name.trim();
    if !ctx_label.is_empty() {
        let source_note = ctx_source
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!(" (source: {s})"))
            .unwrap_or_default();
        if unbound_non_default {
            writeln!(
                w,
                "CONTEXT: {ctx_label}{source_note} (non-default context active in unbound repo; switch with 'sw context use default' if unintended)"
            )?;
        } else {
            writeln!(w, "CONTEXT: {ctx_label}{source_note}")?;
        }
    }
    if let Some(brief) = briefs.first() {
        let mem_total = if brief.host.mem_total_mib > 0 {
            format!("/{}MiB", brief.host.mem_total_mib)
        } else {
            String::new()
        };
        writeln!(
            w,
            "HOST: band={} cpu_load={:.2} mem_available={}MiB{mem_total} heavy_jobs={}",
            brief.host.band,
            brief.host.cpu_load_ratio,
            brief.host.mem_available_mib,
            brief.host.active_heavy_jobs
        )?;
        let tiers = if brief.policy.auto_offload_tiers.is_empty() {
            "-".to_owned()
        } else {
            brief.policy.auto_offload_tiers.join(",")
        };
        let cursor_note = if cursor.is_empty() {
            String::new()
        } else {
            format!(" cursor={cursor}")
        };
        writeln!(
            w,
            "POLICY: auto_offload=[{tiers}] payg_requires_approval={}{cursor_note}",
            brief.policy.payg_requires_approval
        )?;
        if !brief.active_pools.is_empty() {
            render_brief_pools_table(w, &brief.active_pools, no_color)?;
        }
        for alert in &brief.alerts {
            writeln!(w, "ALERT: {alert}")?;
        }
        if let Some(payg) = &brief.payg_summary
            && payg.count > 0
        {
            let inst_list = if payg.instances.is_empty() {
                "none listed".to_owned()
            } else {
                payg.instances.join(", ")
            };
            let note = if payg.note.is_empty() {
                String::new()
            } else {
                format!(" — {}", payg.note)
            };
            writeln!(w, "PAYG: {} ({inst_list}){note}", payg.count)?;
        }
        if brief.catalog_omitted > 0 {
            writeln!(w, "CATALOG OMITTED: {}", brief.catalog_omitted)?;
        }
        let (all_inacc, owners) = cross_context_owners(brief, ctx_name, unbound_non_default);
        for owner in &owners {
            writeln!(
                w,
                "NOTE: pools owned by '{owner}' require --context {owner} (or 'sw context use {owner}')"
            )?;
        }
        if !brief.next_actions.is_empty() {
            let parts: Vec<String> = brief
                .next_actions
                .iter()
                .map(|a| {
                    if all_inacc && let Some(owner) = owners.first() {
                        if a.capability.contains("--context") {
                            a.capability.clone()
                        } else {
                            format!("{} (requires --context {owner})", a.capability)
                        }
                    } else {
                        a.capability.clone()
                    }
                })
                .collect();
            writeln!(w, "NEXT ACTIONS: {}", parts.join(", "))?;
        }
    } else {
        writeln!(w, "no compute-brief telemetry available")?;
    }

    if let Some(err) = manifest_err {
        let p = manifest_path.map_or_else(String::new, |p| p.display().to_string());
        writeln!(w, "WORKLOADS: error reading {p}: {err}")?;
    } else if let (Some(path), Some(m)) = (manifest_path, manifest)
        && !m.workloads.is_empty()
    {
        writeln!(w, "LOCAL WORKLOADS ({}):", path.display())?;
        let mut names: Vec<&String> = m.workloads.keys().collect();
        names.sort();
        let mut table = HumanTable::new(
            no_color,
            ["WORKLOAD", "STRATEGY", "MEMORY", "TAGS", "COMMAND"],
        );
        for name in names {
            let wl = &m.workloads[name];
            let strategy = if wl.strategy.is_empty() {
                STRATEGY_SYNC
            } else {
                wl.strategy.as_str()
            };
            let mem = if wl.memory_mib > 0 {
                format!("{}MiB", wl.memory_mib)
            } else {
                "-".to_owned()
            };
            let tags = if wl.tags.is_empty() {
                "-".to_owned()
            } else {
                wl.tags.join(",")
            };
            table.add_row([name.as_str(), strategy, &mem, &tags, wl.command.as_str()]);
        }
        table.render(w)?;
    }
    Ok(())
}

fn render_brief_pools_table(
    w: &mut dyn Write,
    pools: &[BriefPool],
    no_color: bool,
) -> std::io::Result<()> {
    let has_owner = pools.iter().any(|p| !p.owner_context.trim().is_empty());
    let mut table = if has_owner {
        HumanTable::new(
            no_color,
            [
                "POOL",
                "OWNER",
                "KIND",
                "BILLING",
                "RESIDENCY",
                "CAPACITY/QUOTA",
                "ALLOWANCE",
                "PROFILES",
            ],
        )
    } else {
        HumanTable::new(
            no_color,
            [
                "POOL",
                "KIND",
                "BILLING",
                "RESIDENCY",
                "CAPACITY/QUOTA",
                "ALLOWANCE",
                "PROFILES",
            ],
        )
    };
    for pool in pools {
        let residency = if pool.residency.is_empty() {
            "-"
        } else {
            pool.residency.as_str()
        };
        let cap = format_brief_pool_capacity(pool);
        let allow = format_brief_pool_allowance(pool);
        let profs = format_brief_profiles(&pool.profiles);
        if has_owner {
            let mut owner = if pool.owner_context.trim().is_empty() {
                "-".to_owned()
            } else {
                pool.owner_context.trim().to_owned()
            };
            if pool.accessible == Some(false) {
                owner.push_str(" (inaccessible)");
            }
            table.add_row([
                pool.pool.as_str(),
                &owner,
                pool.kind.as_str(),
                pool.billing_model.as_str(),
                residency,
                &cap,
                &allow,
                &profs,
            ]);
        } else {
            table.add_row([
                pool.pool.as_str(),
                pool.kind.as_str(),
                pool.billing_model.as_str(),
                residency,
                &cap,
                &allow,
                &profs,
            ]);
        }
    }
    table.render(w)
}

fn cross_context_owners(
    brief: &ComputeBrief,
    ctx_name: &str,
    unbound_non_default: bool,
) -> (bool, Vec<String>) {
    let mut remote = 0usize;
    let mut inaccessible = 0usize;
    let mut owners = BTreeSet::new();
    for pool in &brief.active_pools {
        if pool.billing_model == "local_free" {
            continue;
        }
        remote += 1;
        let owner = pool.owner_context.trim();
        let is_inacc = pool.accessible == Some(false)
            || (pool.accessible.is_none()
                && unbound_non_default
                && !owner.is_empty()
                && owner != ctx_name.trim());
        if is_inacc {
            inaccessible += 1;
            if !owner.is_empty() {
                owners.insert(owner.to_owned());
            }
        }
    }
    (
        remote > 0 && inaccessible == remote,
        owners.into_iter().collect(),
    )
}

pub(crate) fn format_brief_pool_capacity(pool: &BriefPool) -> String {
    let mut parts = Vec::new();
    if pool.available_mib > 0 {
        parts.push(format!("{}MiB avail", pool.available_mib));
    }
    if !pool.running.is_empty() {
        parts.push(format!("running={}", pool.running));
    }
    if !pool.starts_24h.is_empty() {
        parts.push(format!("starts_24h={}", pool.starts_24h));
    }
    if parts.is_empty() {
        "-".to_owned()
    } else {
        parts.join(" ")
    }
}

fn format_brief_pool_allowance(pool: &BriefPool) -> String {
    let mut parts = Vec::new();
    if let (Some(rem), Some(lim)) = (pool.allowance_remaining_usd, pool.allowance_limit_usd) {
        parts.push(format!("${rem:.2}/${lim:.2} left"));
    } else if let Some(rem) = pool.allowance_remaining_usd {
        parts.push(format!("${rem:.2} left"));
    }
    if let Some(paused) = pool.paused_usd_h {
        parts.push(format!("idle=${paused:.3}/h"));
    }
    if parts.is_empty() {
        "-".to_owned()
    } else {
        parts.join(" ")
    }
}

fn has_hex_hash_suffix(s: &str) -> bool {
    let Some((_, suffix)) = s.rsplit_once('-') else {
        return false;
    };
    suffix.len() >= 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
}

fn compact_brief_tag(tag: &str) -> Option<&str> {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = trimmed.strip_prefix("from ").unwrap_or(trimmed);
    if has_hex_hash_suffix(candidate) {
        return None;
    }
    Some(trimmed)
}

fn format_brief_profiles(profiles: &[BriefProfile]) -> String {
    if profiles.is_empty() {
        return "-".to_owned();
    }
    profiles
        .iter()
        .map(|p| {
            let mut meta = Vec::new();
            if p.mem_mib > 0 {
                meta.push(format!("{}MiB", p.mem_mib));
            }
            if p.usd_h > 0.0 {
                meta.push(format!("${:.3}/h", p.usd_h));
            }
            let tags: Vec<&str> = p.tags.iter().filter_map(|t| compact_brief_tag(t)).collect();
            if !tags.is_empty() {
                meta.push(format!("[{}]", tags.join(",")));
            }
            if meta.is_empty() {
                p.id.clone()
            } else {
                format!("{} ({})", p.id, meta.join(" "))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_context_binding_source_when_known() {
        let mut out = Vec::new();
        render_compute_brief_table_with_source(
            &mut out,
            "",
            &[],
            None,
            None,
            None,
            "work",
            Some("project-file"),
            false,
            true,
        )
        .expect("render");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("CONTEXT: work (source: project-file)"));
    }

    #[test]
    fn formats_allowance_left_idle_rate_and_strips_snapshot_hash_tags() {
        let pool = BriefPool {
            pool: "boat".to_owned(),
            kind: "boat".to_owned(),
            billing_model: "included_pool".to_owned(),
            allowance_remaining_usd: Some(5.44),
            allowance_limit_usd: Some(20.0),
            paused_usd_h: Some(0.012),
            profiles: vec![
                BriefProfile {
                    id: "boat-android-emu".to_owned(),
                    mem_mib: 16384,
                    usd_h: 0.018,
                    tags: vec![
                        "android-emu".to_owned(),
                        "forge-boat-android-emu-e21aa1244bb1bf8c10461d44".to_owned(),
                    ],
                },
                BriefProfile {
                    id: "boat-snap".to_owned(),
                    mem_mib: 8192,
                    usd_h: 0.036,
                    tags: vec!["from forge-boat-android-emu-e21aa1244bb1bf8c10461d44".to_owned()],
                },
                BriefProfile {
                    id: "local".to_owned(),
                    mem_mib: 18432,
                    usd_h: 0.0,
                    tags: vec!["sw-apple-base".to_owned()],
                },
            ],
            ..BriefPool::default()
        };
        assert_eq!(
            format_brief_pool_allowance(&pool),
            "$5.44/$20.00 left idle=$0.012/h"
        );
        assert_eq!(
            format_brief_profiles(&pool.profiles),
            "boat-android-emu (16384MiB $0.018/h [android-emu]), boat-snap (8192MiB $0.036/h), local (18432MiB [sw-apple-base])"
        );
    }
}
