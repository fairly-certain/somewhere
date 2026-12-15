//! `compute.advise.v1`: single-call `< 1 ms` cached host-pressure + placement intent router
//! with Law 8 pre-commit command-argument redaction.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::json;
use sw_compute::HostPressure;
use sw_kernel_types::{EffectCall, Refusal};
use sw_verb::{Described, Ran, RepeatableRead, Unreadable, Verb};

use crate::Family;
use crate::advise_decision::{DecisionCtx, refused_from_allowance, refused_no_fit};
pub(crate) use crate::advise_sanitize::{redact_arguments, sanitize_command_head};
use crate::advise_types::{
    AdviceMade, AdviseArguments, AdviseHostPressure, AdviseMode, describe_args, infer_memory_mib,
    infer_shape, is_local_row,
};
use crate::allowance::{active_billing_alerts, active_sandbox_count, enforce_compute_allowance};
use crate::failure::{ComputeFailure, reason as compute_reason};
use crate::placement::{FleetProvider, Owned, compose_fleet_with_scope_context};
use crate::plan::{fleet_ledgers, fleet_provider_rows, owned};
use crate::requirements::Locality;

/// `compute.advise.v1`.
#[derive(Debug)]
pub(crate) struct AdviseRead {
    pub(crate) family: Arc<Family>,
}

impl Verb for AdviseRead {
    const NAME: &'static str = "compute.advise.v1";
    type Input = AdviseArguments;
    type Output = AdviceMade;
    type Class = RepeatableRead;
    type Failure = ComputeFailure;
    type Mode = sw_verb::Plain;

    fn describe() -> Described {
        Described::new(
            "Advise local, bound-sandbox, included-pool, or PAYG placement.",
            "Before a build or test when choosing local vs remote compute.",
        )
        .avoid_when("Target is already pinned.")
        .prerequisite(
            "workload inputs",
            Some("Set workload, command, or memory_mib."),
        )
        .example(json!({"workload": "rust-check", "memory_mib": 8192, "mode": "auto"}))
        .arguments(&describe_args())
    }

    fn unreadable(e: Unreadable) -> Self::Failure {
        ComputeFailure::Plan(Refusal::new(
            sw_kernel_types::Code::Failed,
            compute_reason::SW_REQUEST_ADVISE,
            e.redacted(),
        ))
    }

    async fn run(
        &self,
        args: AdviseArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<AdviceMade>, ComputeFailure> {
        let daemon = self.family.daemon()?;
        if let Some(budget) = args.budget_per_hour
            && (!budget.is_finite() || budget < 0.0)
        {
            return Err(ComputeFailure::Plan(Refusal::new(
                sw_kernel_types::Code::Failed,
                compute_reason::SW_REQUEST_ADVISE,
                "budget_per_hour must be a finite number of zero or more",
            )));
        }

        let cmd_head = args
            .command_class
            .as_deref()
            .map(sanitize_command_head)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                args.command
                    .as_deref()
                    .map(sanitize_command_head)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default();

        let memory_mib = infer_memory_mib(&args, &cmd_head);
        let shape = infer_shape(&args, &cmd_head);
        let mode = args.mode.unwrap_or(AdviseMode::Auto);

        let me = daemon.info().id.to_string();
        let mut fleet_rows = fleet_provider_rows(daemon).await?;
        let live_pressure = self.inject_live_host_pressure(&mut fleet_rows, &me);
        let fleet_ledgers = fleet_ledgers(daemon).await?;
        let owned_map = owned(daemon).await?;
        let alerts = active_billing_alerts(&self.family, daemon).await;
        let active_sandboxes = active_sandbox_count(daemon).await;

        let fleet_owned: BTreeMap<(String, String), Owned> = owned_map
            .into_iter()
            .map(|(inst, o)| ((me.clone(), inst), o))
            .collect();

        let ctx = DecisionCtx {
            family: &self.family,
            args: &args,
            cmd_head: &cmd_head,
            memory_mib,
            shape,
            live_pressure: live_pressure.as_ref(),
            hp_summary: live_pressure.as_ref().map(AdviseHostPressure::from),
            fleet_rows: &fleet_rows,
            me: &me,
            fleet_ledgers: &fleet_ledgers,
            fleet_owned: &fleet_owned,
            alerts: &alerts,
            active_sandboxes,
            now: daemon.now(),
            delegation: call.delegation,
        };
        let advice = decide(&ctx, mode)?;

        let summary = format!(
            "Advice: {}{}. {}",
            advice.decision,
            advice
                .instance
                .as_deref()
                .map_or_else(String::new, |i| format!(" ({i})")),
            advice.reason
        );
        let native = json!({
            "decision": advice.decision,
            "instance": advice.instance,
            "command_class": (!cmd_head.is_empty()).then_some(&cmd_head),
            "needs_approval": advice.needs_approval,
        });
        Ok(Ran::new(advice, native, summary))
    }
}

impl AdviseRead {
    fn inject_live_host_pressure(
        &self,
        rows: &mut [FleetProvider],
        me: &str,
    ) -> Option<HostPressure> {
        let mut live = None;
        for entry in rows.iter_mut().filter(|entry| entry.owner == me) {
            if let Some(inst) = self.family.instance(&entry.row.instance)
                && let Some(src) = &inst.host_pressure
            {
                let hp = src.pressure();
                entry.row.host_pressure = Some(hp.clone());
                if live.is_none() || entry.row.primary {
                    live = Some(hp);
                }
            }
        }
        live.or_else(|| {
            rows.iter()
                .filter(|entry| entry.owner == me)
                .find_map(|entry| entry.row.host_pressure.clone())
        })
    }
}

pub(crate) fn decide(
    ctx: &DecisionCtx<'_>,
    mode: AdviseMode,
) -> Result<AdviceMade, ComputeFailure> {
    let pinned = ctx
        .args
        .instance
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // 1. Reuse existing bound sandbox if healthy and matching constraints (unless another instance is pinned).
    if pinned.is_none()
        && let Some(advice) = ctx.try_reuse_bound(mode)
    {
        return Ok(advice);
    }

    // 2. Trivial < 15s commands short-circuit to local unless remote or an explicit instance is forced.
    if pinned.is_none()
        && let Some(advice) = ctx.try_trivial_local(mode)
    {
        return Ok(advice);
    }

    // 3. Filter rows according to mode (and explicit --instance override), then plan without silent PAYG fallback.
    let scoped_rows: Vec<FleetProvider> = ctx
        .fleet_rows
        .iter()
        .filter(|r| match mode {
            AdviseMode::Local => r.owner == ctx.me && is_local_row(&r.row),
            AdviseMode::Remote => r.owner != ctx.me || !is_local_row(&r.row),
            AdviseMode::Auto => true,
        })
        .filter(|r| {
            pinned.is_none_or(|inst| {
                r.row.instance == inst || format!("{}/{}", r.owner, r.row.instance) == inst
            })
        })
        .cloned()
        .collect();
    if let Some(inst) = pinned
        && scoped_rows.is_empty()
    {
        return Ok(AdviceMade {
            decision: "refused".into(),
            instance: Some(inst.to_owned()),
            owner: None,
            billing_model: None,
            account_scope: None,
            estimated_hourly_usd: None,
            estimated_cost_usd: None,
            host_pressure: ctx.hp_summary.clone(),
            reason: format!(
                "Pinned provider instance {inst} is not configured or not eligible for mode {}.",
                match mode {
                    AdviseMode::Auto => "auto",
                    AdviseMode::Local => "local",
                    AdviseMode::Remote => "remote",
                }
            ),
            needs_approval: false,
            plan_digest: None,
            fallback: None,
            next_action: crate::PLAN.into(),
            next_actions: vec![crate::PLAN.into(), "sw compute brief".into()],
        });
    }
    let prefer_remote = match mode {
        AdviseMode::Remote => Some(true),
        AdviseMode::Local => Some(false),
        AdviseMode::Auto => None,
    };
    let locality = (mode == AdviseMode::Local).then_some(Locality::Local);
    let initial_allow_payg = if ctx.args.allow_payg == Some(true) {
        None
    } else {
        Some(false)
    };
    let req = ctx.base_req(initial_allow_payg, locality.clone(), prefer_remote);
    let plan = compose_fleet_with_scope_context(
        req,
        &scoped_rows,
        ctx.fleet_rows,
        ctx.me,
        ctx.fleet_ledgers,
        ctx.fleet_owned,
        ctx.alerts,
        ctx.now,
        ctx.family.contract_version,
    )
    .map_err(ComputeFailure::Plan)?;

    if let Some(sel) = &plan.selected
        && let Some(cand) = plan
            .candidates
            .iter()
            .find(|c| c.owner == sel.owner && c.instance == sel.instance)
    {
        let row = scoped_rows
            .iter()
            .find(|r| r.owner == sel.owner && r.row.instance == sel.instance)
            .map(|r| &r.row);
        let local_inst = (sel.owner == ctx.me)
            .then(|| ctx.family.instance(&sel.instance))
            .flatten();
        if let Err(ComputeFailure::Allowance(msg)) = enforce_compute_allowance(
            ctx.delegation,
            ctx.family.default_allowance.as_ref(),
            row,
            local_inst,
            Some(ctx.memory_mib),
            ctx.args.shards,
            None,
            ctx.active_sandboxes,
        ) {
            return Ok(refused_from_allowance(
                &sel.instance,
                &sel.owner,
                cand,
                row,
                ctx.hp_summary.clone(),
                msg,
                plan.plan_digest,
                true,
            ));
        }
        return Ok(ctx.advice_from_selection(&plan, cand, row, &scoped_rows));
    }

    // 4. Nothing fit without PAYG: check whether PAYG would fit -> ask_approval (zero silent spend).
    if let Some(advice) = ctx.try_payg_approval(&scoped_rows, locality, prefer_remote) {
        return Ok(advice);
    }

    Ok(refused_no_fit(ctx.hp_summary.clone(), &plan))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use jiff::Timestamp;
    use sw_compute::{
        Allocation, BillingModel, Constraints, EconomicsSource, Isolation, Persistence, PriceTier,
        ProviderEconomics,
    };

    use super::{DecisionCtx, decide};
    use crate::Family;
    use crate::advise_types::{AdviseArguments, AdviseMode};
    use crate::placement::{FleetProvider, Ledger, Owned};
    use crate::providers::{Health, ProviderCapacity, ProviderRow};

    const LINUX: &str = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9";
    const MAC: &str = "dmn_01M8AEV7GJ75BND1FYCVPB6HEZ";

    fn base_row(instance: &str, kind: &str, arch: &str, mem_mib: u64) -> ProviderRow {
        ProviderRow {
            instance: instance.into(),
            kind: kind.into(),
            primary: false,
            configuration: Some("sha256:00".into()),
            capabilities: vec!["machine.start.v1".into()],
            constraints: Some(Constraints {
                architectures: vec![arch.into()],
                isolation: Isolation::Vm,
                persistence: Persistence::Persistent,
                max_memory_mib: Some(mem_mib as u32),
                allocation: Allocation::Allocate,
                hosts: Vec::new(),
                channel: false,
            }),
            health: Health::Ok,
            detail: None,
            resources: 0,
            capacity: ProviderCapacity {
                memory_mib: mem_mib,
                known: true,
                reserved_mib: 0,
                generation: 0,
            },
            cost: None,
            economics: None,
            data_locality: None,
            host_pressure: None,
            tags: Vec::new(),
            catalog_only: false,
            active: true,
        }
    }

    fn boat_row(instance: &str) -> ProviderRow {
        let mut r = base_row(instance, "boat", "amd64", 16384);
        r.economics = Some(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::IncludedPool,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: None,
            tiers: vec![PriceTier {
                size: "default".into(),
                vcpu: 4,
                memory_mib: 16384,
                running_usd_per_hour: 0.036,
                stopped_usd_per_day: None,
                available: Some(true),
                unavailable_reason: None,
            }],
            allowance: None,
            quotas: None,
            data_locality: None,
            notes: None,
            account_scope: Some("boat:shared".into()),
            server_ttl_exempt: false,
        });
        r
    }

    #[test]
    fn advise_considers_healthy_federated_peer_apple_local_free_provider() {
        let family = Family {
            slot: sw_compose::FamilyDaemonSlot::default(),
            instances: Vec::new(),
            primary: None,
            contract_version: 1,
            freshness: std::sync::Arc::new(crate::providers::ProviderFreshnessTracker::default()),
            default_allowance: None,
            daily_spend: std::sync::Arc::new(sw_compute::DailySpendTracker::default()),
            artifact_store: None,
        };

        let mut mac_apple = base_row("apple", "apple", "arm64", 18432);
        mac_apple.primary = true;
        mac_apple.economics = Some(ProviderEconomics::local_free(None));

        let mut linux_fc = base_row("firecracker", "firecracker", "amd64", 8192);
        linux_fc.primary = true;
        linux_fc.economics = Some(ProviderEconomics::local_free(None));

        let fleet_rows = vec![
            FleetProvider {
                owner: LINUX.into(),
                row: linux_fc,
            },
            FleetProvider {
                owner: MAC.into(),
                row: mac_apple,
            },
            FleetProvider {
                owner: LINUX.into(),
                row: boat_row("boat"),
            },
            FleetProvider {
                owner: MAC.into(),
                row: boat_row("boat"),
            },
        ];

        let ledgers = BTreeMap::<(String, String), Ledger>::new();
        let owned = BTreeMap::<(String, String), Owned>::new();
        let alerts = BTreeSet::new();
        let now: Timestamp = "2026-11-08T12:00:00Z".parse().expect("ts");

        // 1. Auto mode asking for 12 GiB: local firecracker only has 8 GiB, so compute.advise.v1
        //    sees Mac's healthy federated `apple` (`local_free`, 18 GiB, $0/h) and picks it ahead
        //    of included_pool `boat`!
        let args_12g = AdviseArguments {
            memory_mib: Some(12288),
            ..AdviseArguments::default()
        };
        let ctx = DecisionCtx {
            family: &family,
            args: &args_12g,
            cmd_head: "cargo test",
            memory_mib: 12288,
            shape: None,
            live_pressure: None,
            hp_summary: None,
            fleet_rows: &fleet_rows,
            me: LINUX,
            fleet_ledgers: &ledgers,
            fleet_owned: &owned,
            alerts: &alerts,
            active_sandboxes: 0,
            now,
            delegation: None,
        };
        let advice = decide(&ctx, AdviseMode::Auto).expect("advise auto");
        assert_eq!(advice.decision, "remote");
        assert_eq!(advice.instance.as_deref(), Some("apple"));
        assert_eq!(advice.owner.as_deref(), Some(MAC));
        assert_eq!(advice.billing_model.as_deref(), Some("local_free"));
        assert_eq!(advice.estimated_hourly_usd, Some(0.0));
        assert!(!advice.needs_approval);

        // 2. Remote mode asking for 4 GiB: skips local firecracker and picks Mac's federated
        //    `apple` ($0/h) ahead of `boat` ($0.036/h).
        let args_4g = AdviseArguments {
            memory_mib: Some(4096),
            ..AdviseArguments::default()
        };
        let ctx_remote = DecisionCtx {
            args: &args_4g,
            memory_mib: 4096,
            ..ctx
        };
        let remote_advice = decide(&ctx_remote, AdviseMode::Remote).expect("advise remote");
        assert_eq!(remote_advice.decision, "remote");
        assert_eq!(remote_advice.instance.as_deref(), Some("apple"));
        assert_eq!(remote_advice.owner.as_deref(), Some(MAC));

        // 3. Local mode asking for 4 GiB stays strictly on Linux's firecracker.
        let local_advice = decide(&ctx_remote, AdviseMode::Local).expect("advise local");
        assert_eq!(local_advice.decision, "local");
        assert_eq!(local_advice.instance.as_deref(), Some("firecracker"));
        assert_eq!(local_advice.owner.as_deref(), Some(LINUX));
    }

    #[test]
    fn advise_accounts_for_shared_scope_owned_and_ledgers_when_instance_pinned() {
        use crate::placement::Reservation;

        let family = Family {
            slot: sw_compose::FamilyDaemonSlot::default(),
            instances: Vec::new(),
            primary: None,
            contract_version: 1,
            freshness: std::sync::Arc::new(crate::providers::ProviderFreshnessTracker::default()),
            default_allowance: None,
            daily_spend: std::sync::Arc::new(sw_compute::DailySpendTracker::default()),
            artifact_store: None,
        };

        let fleet_rows = vec![
            FleetProvider {
                owner: LINUX.into(),
                row: boat_row("boat"),
            },
            FleetProvider {
                owner: LINUX.into(),
                row: boat_row("boat-warm"),
            },
            FleetProvider {
                owner: MAC.into(),
                row: boat_row("boat"),
            },
        ];

        // Sibling rows on the shared `boat:shared` scope hold 8192 MiB owned + 4096 MiB reserved,
        // leaving only 4096 MiB free out of 16384 MiB.
        let mut owned = BTreeMap::new();
        owned.insert(
            (LINUX.to_owned(), "boat".to_owned()),
            Owned {
                memory_mib: 8192,
                machines: vec!["boat/m-1".into()],
                unsized_machines: Vec::new(),
            },
        );
        let mut ledgers = BTreeMap::new();
        ledgers.insert(
            (MAC.to_owned(), "boat".to_owned()),
            Ledger {
                instance: "boat".into(),
                generation: 2,
                reserved_mib: 4096,
                placements: vec![Reservation::new("op_mac_res", 4096)],
                daily_spend_micro_usd: BTreeMap::new(),
            },
        );
        let alerts = BTreeSet::new();
        let now: Timestamp = "2026-11-08T12:00:00Z".parse().expect("ts");

        // Pinning `boat-warm` filters candidate rows to `[boat-warm]`, yet shared-scope capacity
        // accounting must still read `(LINUX, boat)` and `(MAC, boat)` from full `ctx.fleet_rows`.
        // Exact boundary: 4097 MiB is refused for capacity, while 4096 MiB fits.
        let args_4097 = AdviseArguments {
            instance: Some("boat-warm".into()),
            memory_mib: Some(4097),
            ..AdviseArguments::default()
        };
        let ctx_4097 = DecisionCtx {
            family: &family,
            args: &args_4097,
            cmd_head: "cargo test",
            memory_mib: 4097,
            shape: None,
            live_pressure: None,
            hp_summary: None,
            fleet_rows: &fleet_rows,
            me: LINUX,
            fleet_ledgers: &ledgers,
            fleet_owned: &owned,
            alerts: &alerts,
            active_sandboxes: 0,
            now,
            delegation: None,
        };
        let refused = decide(&ctx_4097, AdviseMode::Auto).expect("advise 4097");
        assert_eq!(
            refused.decision, "refused",
            "pinned boat-warm must see sibling owned + reserved memory across boat:shared: {refused:?}"
        );
        assert!(
            refused.reason.contains("boat-warm (capacity)"),
            "expected capacity refusal on boat-warm, got {:?}",
            refused.reason
        );

        let args_4096 = AdviseArguments {
            instance: Some("boat-warm".into()),
            memory_mib: Some(4096),
            ..AdviseArguments::default()
        };
        let ctx_4096 = DecisionCtx {
            args: &args_4096,
            memory_mib: 4096,
            ..ctx_4097
        };
        let accepted = decide(&ctx_4096, AdviseMode::Auto).expect("advise 4096");
        assert_eq!(accepted.decision, "remote");
        assert_eq!(accepted.instance.as_deref(), Some("boat-warm"));
    }

    #[test]
    fn advise_auto_prefers_local_firecracker_over_earlier_peer_apple_without_economics() {
        let family = Family {
            slot: sw_compose::FamilyDaemonSlot::default(),
            instances: Vec::new(),
            primary: None,
            contract_version: 1,
            freshness: std::sync::Arc::new(crate::providers::ProviderFreshnessTracker::default()),
            default_allowance: None,
            daily_spend: std::sync::Arc::new(sw_compute::DailySpendTracker::default()),
            artifact_store: None,
        };

        let mut peer_apple = base_row("apple", "apple", "arm64", 18432);
        peer_apple.primary = true;
        // Explicitly leave `economics: None` on both rows.
        let mut local_fc = base_row("firecracker", "firecracker", "amd64", 8192);
        local_fc.primary = true;

        // Peer `apple` listed BEFORE local `firecracker`.
        let fleet_rows = vec![
            FleetProvider {
                owner: MAC.into(),
                row: peer_apple,
            },
            FleetProvider {
                owner: LINUX.into(),
                row: local_fc,
            },
        ];

        let ledgers = BTreeMap::new();
        let owned = BTreeMap::new();
        let alerts = BTreeSet::new();
        let now: Timestamp = "2026-11-08T12:00:00Z".parse().expect("ts");
        let args = AdviseArguments {
            memory_mib: Some(4096),
            ..AdviseArguments::default()
        };
        let ctx = DecisionCtx {
            family: &family,
            args: &args,
            cmd_head: "cargo test",
            memory_mib: 4096,
            shape: None,
            live_pressure: None,
            hp_summary: None,
            fleet_rows: &fleet_rows,
            me: LINUX,
            fleet_ledgers: &ledgers,
            fleet_owned: &owned,
            alerts: &alerts,
            active_sandboxes: 0,
            now,
            delegation: None,
        };

        let advice = decide(&ctx, AdviseMode::Auto).expect("advise auto");
        assert_eq!(advice.decision, "local");
        assert_eq!(advice.instance.as_deref(), Some("firecracker"));
        assert_eq!(advice.owner.as_deref(), Some(LINUX));

        // Even with `primary: false` and `economics: None` on both rows, local still beats peer.
        let non_primary_rows = vec![
            FleetProvider {
                owner: MAC.into(),
                row: base_row("apple", "apple", "arm64", 18432),
            },
            FleetProvider {
                owner: LINUX.into(),
                row: base_row("firecracker", "firecracker", "amd64", 8192),
            },
        ];
        let ctx_non_primary = DecisionCtx {
            fleet_rows: &non_primary_rows,
            ..ctx
        };
        let advice_non_primary =
            decide(&ctx_non_primary, AdviseMode::Auto).expect("advise auto non-primary");
        assert_eq!(advice_non_primary.instance.as_deref(), Some("firecracker"));
        assert_eq!(advice_non_primary.owner.as_deref(), Some(LINUX));
    }
}
