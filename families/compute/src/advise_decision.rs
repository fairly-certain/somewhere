//! Placement decision helpers and selection formatting for [`crate::advise`].

use std::collections::{BTreeMap, BTreeSet};

use sw_compute::{BillingModel, HostPressure};
use sw_kernel_types::Delegation;

use crate::Family;
use crate::advise_types::{
    AdviceFallback, AdviceMade, AdviseArguments, AdviseHostPressure, AdviseMode, RowBillingExt,
    is_local_row, is_trivial_command, summarize_rejections,
};
use crate::allowance::enforce_compute_allowance;
use crate::failure::ComputeFailure;
use crate::fleet_dedup::{account_scope, aggregate_scope_owned, effective_scope_ledger};
use crate::placement::{
    Candidate, FleetProvider, Ledger, Owned, Plan, compose_fleet_with_scope_context,
    deduplicate_fleet_rows, evaluate_with_alerts,
};
use crate::providers::ProviderRow;
use crate::requirements::{Locality, Requirements, WorkloadShape};

pub(crate) struct DecisionCtx<'a> {
    pub(crate) family: &'a Family,
    pub(crate) args: &'a AdviseArguments,
    pub(crate) cmd_head: &'a str,
    pub(crate) memory_mib: u64,
    pub(crate) shape: Option<WorkloadShape>,
    pub(crate) live_pressure: Option<&'a HostPressure>,
    pub(crate) hp_summary: Option<AdviseHostPressure>,
    pub(crate) fleet_rows: &'a [FleetProvider],
    pub(crate) me: &'a str,
    pub(crate) fleet_ledgers: &'a BTreeMap<(String, String), Ledger>,
    pub(crate) fleet_owned: &'a BTreeMap<(String, String), Owned>,
    pub(crate) alerts: &'a BTreeSet<String>,
    pub(crate) active_sandboxes: usize,
    pub(crate) now: jiff::Timestamp,
    pub(crate) delegation: Option<&'a Delegation>,
}

impl<'a> DecisionCtx<'a> {
    pub(crate) fn base_req(
        &self,
        allow_payg: Option<bool>,
        locality: Option<Locality>,
        prefer_remote: Option<bool>,
    ) -> Requirements {
        let providers = self
            .args
            .instance
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|inst| vec![inst.to_owned()])
            .unwrap_or_default();
        Requirements {
            architecture: None,
            memory_mib: self.memory_mib,
            persistence: None,
            isolation: None,
            capabilities: Vec::new(),
            providers,
            locality,
            budget_per_hour: self.args.budget_per_hour,
            residency: self.args.residency,
            jurisdiction: self.args.jurisdiction,
            region: self.args.region.clone(),
            tags: self.args.tags.clone(),
            workload_shape: self.shape,
            prefer_remote,
            allow_payg,
        }
    }

    pub(crate) fn try_reuse_bound(&self, mode: AdviseMode) -> Option<AdviceMade> {
        if mode == AdviseMode::Local {
            return None;
        }
        let bound = self
            .args
            .bound_target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let bound_inst = bound.split('/').next().unwrap_or(bound);
        let deduped = deduplicate_fleet_rows(self.fleet_rows, self.me, None, &[]);
        let fp = deduped
            .iter()
            .find(|r| r.owner == self.me && r.row.instance == bound_inst)
            .or_else(|| deduped.iter().find(|r| r.row.instance == bound_inst))
            .or_else(|| {
                deduped
                    .iter()
                    .find(|r| r.owner == self.me && r.row.kind == bound_inst && r.row.primary)
            })
            .or_else(|| {
                deduped
                    .iter()
                    .find(|r| r.row.kind == bound_inst && r.row.primary)
            })
            .or_else(|| deduped.iter().find(|r| r.row.kind == bound_inst))?;
        let req = self.base_req(self.args.allow_payg, None, None);
        let ledger = effective_scope_ledger(fp, self.fleet_rows, self.fleet_ledgers);
        let scope_owned = aggregate_scope_owned(self.fleet_rows, self.fleet_owned);
        let empty_owned = Owned::default();
        let held = account_scope(&fp.row)
            .and_then(|scope| scope_owned.get(scope))
            .or_else(|| {
                self.fleet_owned
                    .get(&(fp.owner.clone(), fp.row.instance.clone()))
            })
            .unwrap_or(&empty_owned);
        let cand = evaluate_with_alerts(
            &req,
            &fp.row,
            &fp.owner,
            fp.owner == self.me,
            &ledger,
            held,
            self.alerts,
        );
        let only_cap_unknown = is_local_row(&fp.row)
            && !cand.reasons.is_empty()
            && cand
                .reasons
                .iter()
                .all(|r| r.code == crate::placement::ReasonCode::CapacityUnknown);
        if (!cand.accepted && !only_cap_unknown)
            || enforce_compute_allowance(
                self.delegation,
                self.family.default_allowance.as_ref(),
                Some(&fp.row),
                (fp.owner == self.me)
                    .then(|| self.family.instance(&fp.row.instance))
                    .flatten(),
                Some(self.memory_mib),
                self.args.shards,
                None,
                self.active_sandboxes,
            )
            .is_err()
        {
            return None;
        }
        let billing = cand
            .billing_model
            .or_else(|| fp.row.billing_model())
            .map(|b| b.as_str().to_owned());
        let scope = fp
            .row
            .economics
            .as_ref()
            .and_then(|e| e.account_scope.clone());
        let hourly = cand.cost.as_ref().map(|c| c.per_hour);
        let has_declared_workload = self
            .args
            .workload
            .as_deref()
            .is_some_and(|w| !w.trim().is_empty());
        let next_action = if has_declared_workload {
            "sw offload run".into()
        } else {
            "sw dev run -- <cmd>".into()
        };
        let next_actions = if has_declared_workload {
            vec![
                "sw offload run".into(),
                "sw dev run -- <cmd>".into(),
                crate::PLAN.into(),
            ]
        } else {
            vec![
                "sw dev run -- <cmd>".into(),
                "sw offload run".into(),
                crate::PLAN.into(),
            ]
        };
        Some(AdviceMade {
            decision: "reuse_bound".into(),
            instance: Some(fp.row.instance.clone()),
            owner: Some(fp.owner.clone()),
            billing_model: billing,
            account_scope: scope,
            estimated_hourly_usd: hourly,
            estimated_cost_usd: hourly,
            host_pressure: self.hp_summary.clone(),
            reason: format!(
                "Bound sandbox {bound} is healthy and matches workload constraints. Use `sw dev run -- <cmd>` to delta-sync and run a local git checkout, or `sw offload run` for a declared .somewhere/workloads.yaml or self-contained workload."
            ),
            needs_approval: false,
            plan_digest: None,
            fallback: None,
            next_action,
            next_actions,
        })
    }

    pub(crate) fn try_trivial_local(&self, mode: AdviseMode) -> Option<AdviceMade> {
        if mode == AdviseMode::Remote
            || self.args.shards.unwrap_or(1) > 1
            || !is_trivial_command(self.args, self.cmd_head)
        {
            return None;
        }
        let local_rows: Vec<FleetProvider> = self
            .fleet_rows
            .iter()
            .filter(|r| r.owner == self.me && is_local_row(&r.row))
            .cloned()
            .collect();
        if local_rows.is_empty() {
            return None;
        }
        let req = self.base_req(Some(false), Some(Locality::Local), Some(false));
        let plan = compose_fleet_with_scope_context(
            req,
            &local_rows,
            self.fleet_rows,
            self.me,
            self.fleet_ledgers,
            self.fleet_owned,
            self.alerts,
            self.now,
            self.family.contract_version,
        )
        .ok()?;
        let sel = plan.selected.as_ref()?;
        let fp = local_rows.iter().find(|r| r.row.instance == sel.instance)?;
        enforce_compute_allowance(
            self.delegation,
            self.family.default_allowance.as_ref(),
            Some(&fp.row),
            self.family.instance(&fp.row.instance),
            Some(self.memory_mib),
            self.args.shards,
            None,
            self.active_sandboxes,
        )
        .ok()?;
        Some(AdviceMade {
            decision: "local".into(),
            instance: Some(sel.instance.clone()),
            owner: Some(sel.owner.clone()),
            billing_model: Some("local_free".into()),
            account_scope: None,
            estimated_hourly_usd: Some(0.0),
            estimated_cost_usd: Some(0.0),
            host_pressure: self.hp_summary.clone(),
            reason: "Short/trivial workload (<15s) stays local with zero remote overhead.".into(),
            needs_approval: false,
            plan_digest: Some(plan.plan_digest),
            fallback: None,
            next_action: "sw offload run --mode local".into(),
            next_actions: vec!["sw offload run".into()],
        })
    }

    pub(crate) fn try_payg_approval(
        &self,
        scoped_rows: &[FleetProvider],
        locality: Option<Locality>,
        prefer_remote: Option<bool>,
    ) -> Option<AdviceMade> {
        if self.args.allow_payg == Some(true) {
            return None;
        }
        let payg_req = self.base_req(None, locality, prefer_remote);
        let payg_plan = compose_fleet_with_scope_context(
            payg_req,
            scoped_rows,
            self.fleet_rows,
            self.me,
            self.fleet_ledgers,
            self.fleet_owned,
            self.alerts,
            self.now,
            self.family.contract_version,
        )
        .ok()?;
        let sel = payg_plan.selected.as_ref()?;
        let cand = payg_plan
            .candidates
            .iter()
            .find(|c| c.owner == sel.owner && c.instance == sel.instance)?;
        let row = scoped_rows
            .iter()
            .find(|r| r.owner == sel.owner && r.row.instance == sel.instance)
            .map(|r| &r.row);
        let local_inst = (sel.owner == self.me)
            .then(|| self.family.instance(&sel.instance))
            .flatten();
        if let Err(ComputeFailure::Allowance(msg)) = enforce_compute_allowance(
            self.delegation,
            self.family.default_allowance.as_ref(),
            row,
            local_inst,
            Some(self.memory_mib),
            self.args.shards,
            None,
            self.active_sandboxes,
        ) {
            return Some(refused_from_allowance(
                &sel.instance,
                &sel.owner,
                cand,
                row,
                self.hp_summary.clone(),
                msg,
                payg_plan.plan_digest,
                false,
            ));
        }
        let hourly = cand.cost.as_ref().map(|c| c.per_hour);
        let scope = row.and_then(|r| r.economics.as_ref().and_then(|e| e.account_scope.clone()));
        let dev_cmd = format!(
            "sw dev up --provider {} && sw dev run -- <cmd> && sw dev down",
            sel.instance
        );
        let offload_cmd = format!("sw offload run --instance {} --allow-payg", sel.instance);
        Some(AdviceMade {
            decision: "ask_approval".into(),
            instance: Some(sel.instance.clone()),
            owner: Some(sel.owner.clone()),
            billing_model: cand
                .billing_model
                .or_else(|| row.and_then(RowBillingExt::billing_model))
                .map(|b| b.as_str().to_owned()),
            account_scope: scope,
            estimated_hourly_usd: hourly,
            estimated_cost_usd: hourly,
            host_pressure: self.hp_summary.clone(),
            reason: format!(
                "No local or included_pool provider fits; PAYG instance {} fits at ${:.4}/h and requires explicit approval before spend. After approval, use `{dev_cmd}` to sync a local git checkout or `{offload_cmd}` for a self-contained/declared workload.",
                sel.instance,
                hourly.unwrap_or(0.0)
            ),
            needs_approval: true,
            plan_digest: Some(payg_plan.plan_digest),
            fallback: None,
            next_action: offload_cmd,
            next_actions: vec![dev_cmd, "sw offload run".into(), crate::PLAN.into()],
        })
    }

    pub(crate) fn advice_from_selection(
        &self,
        plan: &Plan,
        cand: &Candidate,
        row: Option<&ProviderRow>,
        scoped_rows: &[FleetProvider],
    ) -> AdviceMade {
        let billing = cand
            .billing_model
            .or_else(|| row.and_then(RowBillingExt::billing_model));
        let is_local_billing = billing == Some(BillingModel::LocalFree)
            || (billing.is_none() && row.is_some_and(|r| r.primary));
        let is_local_host = cand.owner == self.me && is_local_billing;
        let decision = if is_local_host { "local" } else { "remote" };
        let hourly = cand
            .cost
            .as_ref()
            .map(|c| c.per_hour)
            .or(is_local_billing.then_some(0.0));
        let scope = row.and_then(|r| r.economics.as_ref().and_then(|e| e.account_scope.clone()));
        let band_str = self.live_pressure.map_or("quiet", |hp| hp.band.as_str());
        let vpn_note = if self.args.needs_vpn == Some(true) && !is_local_host {
            " Verify corporate VPN reachability for remote execution."
        } else {
            ""
        };
        let dev_cmd = format!(
            "sw dev up --provider {} && sw dev run -- <cmd> && sw dev down",
            cand.instance
        );
        let offload_cmd = format!("sw offload run --mode remote --instance {}", cand.instance);
        let has_declared_workload = self
            .args
            .workload
            .as_deref()
            .is_some_and(|w| !w.trim().is_empty());
        let reason = if is_local_host {
            format!(
                "Host pressure is {band_str}; running locally on {} at $0.00/h.{vpn_note}",
                cand.instance
            )
        } else if is_local_billing {
            format!(
                "Host pressure is {band_str}; selected federated peer {} on {} (local_free) at $0.00/h.{vpn_note}",
                cand.instance, cand.owner
            )
        } else {
            format!(
                "Host pressure is {band_str}; selected {} ({}) at ${:.4}/h.{vpn_note} Use `{dev_cmd}` to sync and run a local git checkout; `sw offload run` is for self-contained or declared .somewhere/workloads.yaml workloads and requires daemon write approval unless pre-approved.",
                cand.instance,
                billing.map_or("remote", BillingModel::as_str),
                hourly.unwrap_or(0.0)
            )
        };
        let fallback = if !is_local_host {
            plan.candidates
                .iter()
                .find(|c| {
                    c.accepted
                        && c.owner == self.me
                        && (c.billing_model == Some(BillingModel::LocalFree)
                            || (c.billing_model.is_none()
                                && scoped_rows.iter().any(|r| {
                                    r.owner == self.me
                                        && r.row.instance == c.instance
                                        && is_local_row(&r.row)
                                })))
                })
                .map(|loc| AdviceFallback {
                    decision: "local".into(),
                    instance: Some(loc.instance.clone()),
                    reason: format!("Local host {} is available as fallback.", loc.instance),
                })
        } else {
            scoped_rows.iter().find_map(|r| {
                plan.candidates
                    .iter()
                    .find(|c| {
                        c.accepted
                            && c.owner == r.owner
                            && c.instance == r.row.instance
                            && (c.billing_model == Some(BillingModel::IncludedPool)
                                || (c.owner != self.me
                                    && c.billing_model == Some(BillingModel::LocalFree)))
                    })
                    .map(|rem| AdviceFallback {
                        decision: "remote".into(),
                        instance: Some(rem.instance.clone()),
                        reason: if rem.owner != self.me
                            && rem.billing_model == Some(BillingModel::LocalFree)
                        {
                            format!(
                                "Federated peer {} on {} is available if local load rises.",
                                rem.instance, rem.owner
                            )
                        } else {
                            format!(
                                "Included-pool instance {} is available if local load rises.",
                                rem.instance
                            )
                        },
                    })
            })
        };
        let (next_action, next_actions) = if is_local_host {
            (
                "sw offload run --mode local".into(),
                vec![
                    "sw offload run".into(),
                    crate::PLAN.into(),
                    crate::APPLY.into(),
                ],
            )
        } else if has_declared_workload {
            (
                offload_cmd.clone(),
                vec![offload_cmd, dev_cmd, crate::PLAN.into()],
            )
        } else {
            (
                dev_cmd.clone(),
                vec![dev_cmd, offload_cmd, crate::PLAN.into()],
            )
        };
        AdviceMade {
            decision: decision.into(),
            instance: Some(cand.instance.clone()),
            owner: Some(cand.owner.clone()),
            billing_model: billing.map(|b| b.as_str().to_owned()),
            account_scope: scope,
            estimated_hourly_usd: hourly,
            estimated_cost_usd: hourly,
            host_pressure: self.hp_summary.clone(),
            reason,
            needs_approval: false,
            plan_digest: Some(plan.plan_digest.clone()),
            fallback,
            next_action,
            next_actions,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn refused_from_allowance(
    instance: &str,
    owner: &str,
    cand: &Candidate,
    row: Option<&ProviderRow>,
    hp_summary: Option<AdviseHostPressure>,
    reason: String,
    plan_digest: String,
    include_plan_action: bool,
) -> AdviceMade {
    let hourly = cand.cost.as_ref().map(|c| c.per_hour);
    let mut next_actions = vec!["sw agent grant".into()];
    if include_plan_action {
        next_actions.push(crate::PLAN.into());
    }
    AdviceMade {
        decision: "refused".into(),
        instance: Some(instance.to_owned()),
        owner: Some(owner.to_owned()),
        billing_model: cand
            .billing_model
            .or_else(|| row.and_then(RowBillingExt::billing_model))
            .map(|b| b.as_str().to_owned()),
        account_scope: row.and_then(|r| r.economics.as_ref().and_then(|e| e.account_scope.clone())),
        estimated_hourly_usd: hourly,
        estimated_cost_usd: hourly,
        host_pressure: hp_summary,
        reason,
        needs_approval: false,
        plan_digest: Some(plan_digest),
        fallback: None,
        next_action: "sw agent grant".into(),
        next_actions,
    }
}

pub(crate) fn refused_no_fit(hp_summary: Option<AdviseHostPressure>, plan: &Plan) -> AdviceMade {
    AdviceMade {
        decision: "refused".into(),
        instance: None,
        owner: None,
        billing_model: None,
        account_scope: None,
        estimated_hourly_usd: None,
        estimated_cost_usd: None,
        host_pressure: hp_summary,
        reason: summarize_rejections(&plan.candidates),
        needs_approval: false,
        plan_digest: Some(plan.plan_digest.clone()),
        fallback: None,
        next_action: crate::PLAN.into(),
        next_actions: vec![crate::PLAN.into(), "sw compute brief".into()],
    }
}
