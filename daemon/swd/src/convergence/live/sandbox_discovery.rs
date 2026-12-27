//! VM-only sweep eligibility, automatic sandbox discovery (`sw://views/machines` +
//! `sw://views/providers`), and peer wake-convergence receipt verification.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::LiveConvergenceExecutor;
use crate::convergence::sleeping_sweep::{
    SandboxPowerState, classify_sandbox_power, is_failed_upgrade_status,
};
use crate::convergence::{StepContext, TargetOutcome, reason};

/// Splits an optional `<provider_instance>::<machine>` qualified target string.
pub(super) fn split_qualified_sandbox(target: &str) -> (Option<&str>, &str) {
    let trimmed = target.trim();
    if let Some((inst, machine)) = trimmed.split_once("::") {
        let inst = inst.trim();
        let machine = machine.trim();
        if !inst.is_empty() && !machine.is_empty() {
            return (Some(inst), machine);
        }
    }
    (None, trimmed)
}

const NON_VM_KINDS: &[&str] = &[
    "docker",
    "podman",
    "hostdir",
    "container",
    "process",
    "lxc",
    "runc",
];

const MANAGED_VM_KINDS: &[&str] = &[
    "firecracker",
    "fc",
    "apple",
    "vz",
    "qemu",
    "kvm",
    "vm",
    "microvm",
];

fn text(row: &Value, key: &str) -> Option<String> {
    row.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn provider_has_guest_upgrade(provider: &Value) -> bool {
    provider
        .get("capabilities")
        .and_then(Value::as_array)
        .is_some_and(|caps| {
            caps.iter()
                .any(|c| c.as_str() == Some(sw_names::GUEST_UPGRADE_V1))
        })
}

fn provider_isolation(provider: &Value) -> Option<String> {
    provider
        .pointer("/constraints/isolation")
        .or_else(|| provider.get("isolation"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
}

fn match_provider<'a>(
    machine_row: &Value,
    providers: &'a [Value],
    context: &str,
) -> Option<&'a Value> {
    let instance = text(machine_row, "provider_instance").or_else(|| {
        machine_row
            .pointer("/fleet/provider")
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    let prefix = text(machine_row, "machine").and_then(|m| m.split('/').next().map(str::to_owned));
    let ctx_ok = |p: &&Value| text(p, "context").is_none_or(|c| c == context);
    if let Some(inst) = instance.as_deref()
        && let Some(found) = providers
            .iter()
            .filter(ctx_ok)
            .find(|p| text(p, "instance").as_deref() == Some(inst))
    {
        return Some(found);
    }
    if let Some(pref) = prefix.as_deref() {
        return providers.iter().filter(ctx_ok).find(|p| {
            text(p, "instance").as_deref() == Some(pref)
                || text(p, "kind").is_some_and(|k| k.eq_ignore_ascii_case(pref))
        });
    }
    None
}

/// Checks whether a `machines` row represents a managed VM eligible for sleeping sweeps.
///
/// Rejects `docker`, `hostdir`, `container`, `process`, and any provider declaring
/// `container`/`process` isolation. Requires either `guest.upgrade.v1` capability,
/// `vm`/`microvm` isolation, or a managed VM provider kind.
pub(super) fn check_vm_sweep_eligibility(
    machine_row: &Value,
    providers: &[Value],
    context: &str,
) -> Result<(), String> {
    let machine = text(machine_row, "machine").unwrap_or_else(|| "<unnamed>".into());
    let prefix = text(machine_row, "machine")
        .and_then(|m| m.split('/').next().map(|s| s.to_ascii_lowercase()));
    let row_provider = text(machine_row, "provider")
        .or_else(|| {
            machine_row
                .pointer("/fleet/provider")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .map(|s| s.to_ascii_lowercase());
    let row_isolation = text(machine_row, "isolation").map(|s| s.to_ascii_lowercase());

    if let Some(iso) = row_isolation.as_deref()
        && matches!(iso, "container" | "process")
    {
        return Err(format!(
            "sandbox {machine} has isolation={iso}; sleeping sweeps only manage VMs"
        ));
    }
    if let Some(pref) = prefix.as_deref()
        && NON_VM_KINDS.contains(&pref)
    {
        return Err(format!(
            "sandbox {machine} uses non-VM provider {pref}; sleeping sweeps only manage VMs"
        ));
    }
    if let Some(prov) = row_provider.as_deref()
        && NON_VM_KINDS.contains(&prov)
    {
        return Err(format!(
            "sandbox {machine} uses non-VM provider {prov}; sleeping sweeps only manage VMs"
        ));
    }

    if let Some(provider) = match_provider(machine_row, providers, context) {
        let kind = text(provider, "kind")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let inst = text(provider, "instance").unwrap_or_else(|| kind.clone());
        if NON_VM_KINDS.contains(&kind.as_str()) {
            return Err(format!(
                "sandbox {machine} runs on non-VM provider {inst} (kind={kind}); sleeping sweeps only manage VMs"
            ));
        }
        if let Some(iso) = provider_isolation(provider)
            && matches!(iso.as_str(), "container" | "process")
        {
            return Err(format!(
                "sandbox {machine} runs on provider {inst} with isolation={iso}; sleeping sweeps only manage VMs"
            ));
        }
        let iso = provider_isolation(provider);
        let eligible = provider_has_guest_upgrade(provider)
            || matches!(iso.as_deref(), Some("vm" | "microvm"))
            || MANAGED_VM_KINDS.contains(&kind.as_str());
        return if eligible {
            Ok(())
        } else {
            Err(format!(
                "sandbox {machine} runs on provider {inst} (kind={kind}) without guest.upgrade.v1 or vm isolation"
            ))
        };
    }

    let vm_by_name = prefix
        .as_deref()
        .is_some_and(|p| MANAGED_VM_KINDS.contains(&p))
        || row_provider
            .as_deref()
            .is_some_and(|p| MANAGED_VM_KINDS.contains(&p));
    let vm_by_fields = matches!(row_isolation.as_deref(), Some("vm" | "microvm"))
        || machine_row
            .get("guestd_version")
            .is_some_and(|v| !v.is_null())
        || machine_row
            .get("guest_control_protocol")
            .is_some_and(|v| !v.is_null());
    if vm_by_name || vm_by_fields {
        Ok(())
    } else {
        Err(format!(
            "sandbox {machine} is not a recognized managed VM provider or lacks guest.upgrade.v1 capability"
        ))
    }
}

/// Verifies a peer-owned VM's inline lazy wake convergence receipt returned by
/// `machine.start.v1`, without ever sending the coordinator's local binary path.
///
/// Prefers fresh wake receipt fields over stale inventory (`/row/`), requires an explicit
/// `guest_upgrade_status` in `["upgraded", "up_to_date"]`, requires matching
/// `guestd_version`, and when `pinned` is set requires matching `guest_manifest_digest`.
pub(super) fn verify_peer_wake_convergence(
    machine: &str,
    target_version: &str,
    pinned: Option<&str>,
    wake_detail: Option<&Value>,
) -> TargetOutcome {
    let fail = |message: String| TargetOutcome::Failed {
        reason: reason::SW_CONVERGE_HALTED,
        message,
    };
    let Some(detail) = wake_detail else {
        return fail(format!(
            "peer-owned sandbox {machine} has no wake convergence receipt to confirm {target_version}"
        ));
    };
    let status = detail
        .pointer("/output/machine/guest_upgrade_status")
        .or_else(|| detail.pointer("/machine/guest_upgrade_status"))
        .or_else(|| detail.get("guest_upgrade_status"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(st) = status else {
        return fail(format!(
            "peer wake convergence on {machine} returned no guest_upgrade_status to confirm {target_version}"
        ));
    };
    let st_lower = st.to_ascii_lowercase();
    if is_failed_upgrade_status(&st_lower)
        || !matches!(st_lower.as_str(), "upgraded" | "up_to_date")
    {
        return fail(format!(
            "peer wake convergence on {machine} reported non-converged guest_upgrade_status {st}"
        ));
    }
    // Prefer fresh receipt fields directly on `machine` / `output.machine` before `/row/`.
    let ver = detail
        .pointer("/output/machine/guestd_version")
        .or_else(|| detail.pointer("/machine/guestd_version"))
        .or_else(|| detail.pointer("/output/guestd_version"))
        .or_else(|| detail.get("guestd_version"))
        .or_else(|| detail.pointer("/output/machine/row/guestd_version"))
        .or_else(|| detail.pointer("/machine/row/guestd_version"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(ver) = ver else {
        return fail(format!(
            "peer wake convergence on {machine} returned no guestd_version to confirm {target_version} (status={st})"
        ));
    };
    if ver.trim_start_matches('v') != target_version.trim_start_matches('v') {
        return fail(format!(
            "peer wake convergence on {machine} reported guestd_version {ver}, expected {target_version} (status={st})"
        ));
    }
    let digest = detail
        .pointer("/output/machine/guest_manifest_digest")
        .or_else(|| detail.pointer("/machine/guest_manifest_digest"))
        .or_else(|| detail.pointer("/output/guest_manifest_digest"))
        .or_else(|| detail.get("guest_manifest_digest"))
        .or_else(|| detail.pointer("/output/machine/row/guest_manifest_digest"))
        .or_else(|| detail.pointer("/machine/row/guest_manifest_digest"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(expected_digest) = pinned {
        match digest {
            Some(actual) if actual.eq_ignore_ascii_case(expected_digest) => {}
            Some(actual) => {
                return fail(format!(
                    "peer wake convergence on {machine} reported guest_manifest_digest {actual}, expected pinned {expected_digest}"
                ));
            }
            None => {
                return fail(format!(
                    "peer wake convergence on {machine} returned no guest_manifest_digest to confirm pinned {expected_digest}"
                ));
            }
        }
    }
    let mut out = json!({
        "peer_wake_converged": true,
        "guestd_version": ver,
        "guest_upgrade_status": st,
    });
    if let Some(d) = digest {
        out["guest_manifest_digest"] = json!(d);
    }
    TargetOutcome::Succeeded { detail: out }
}

impl LiveConvergenceExecutor {
    pub(super) async fn discover_sandboxes_step(
        &self,
        ctx: &StepContext,
    ) -> Result<Vec<String>, String> {
        let machines = self.dispatch.view_rows("machines", &ctx.context).await?;
        let providers = self
            .dispatch
            .view_rows("providers", &ctx.context)
            .await
            .unwrap_or_default();
        let local_daemon = self.dispatch.local_daemon();
        let context = ctx.context.as_str();
        // Deduplicate by (owner, provider_instance, machine) so two instances sharing a
        // machine name are both preserved and emitted as `<instance>::<machine>`.
        let mut entries: BTreeSet<(String, String, String)> = BTreeSet::new();
        for row in &machines {
            if text(row, "context").is_some_and(|c| c != context) {
                continue;
            }
            if check_vm_sweep_eligibility(row, &providers, context).is_err() {
                continue;
            }
            let owner = text(row, "owner").unwrap_or_default();
            let is_peer = !owner.is_empty() && local_daemon.as_deref() != Some(owner.as_str());
            if is_peer && classify_sandbox_power(row) == SandboxPowerState::Running {
                // Already-running peer VMs cannot be converged via coordinator local path
                // or peer wake; exclude them from auto-discovery so sleeping sweeps proceed.
                continue;
            }
            let inst = text(row, "provider_instance")
                .or_else(|| {
                    row.pointer("/fleet/provider")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            if let Some(name) = text(row, "machine").or_else(|| text(row, "key")) {
                entries.insert((owner, inst, name));
            }
        }
        let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
        for (_, _, machine) in &entries {
            *name_counts.entry(machine.to_ascii_lowercase()).or_default() += 1;
        }
        let mut out = BTreeSet::new();
        for (_, inst, machine) in entries {
            let collides = name_counts
                .get(&machine.to_ascii_lowercase())
                .is_some_and(|&n| n > 1);
            if collides && !inst.is_empty() {
                out.insert(format!("{inst}::{machine}"));
            } else {
                out.insert(machine);
            }
        }
        Ok(out.into_iter().collect())
    }
}
