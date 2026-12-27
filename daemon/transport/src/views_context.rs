//! Context-ownership View filtering and `compute-brief` enrichment helpers.

use serde_json::{Value, json};
use sw_kernel::ContextId;

/// Provider-ownership policy consulted when filtering `machines` / `machine-summary` /
/// `endpoints` Views and enriching `compute-brief` rows with context ownership.
pub trait ContextViewPolicy: Send + Sync + std::fmt::Debug {
    /// Whether any context declares provider bindings in host config.
    fn has_provider_bindings(&self) -> bool;
    /// Whether `instance_id` is a locally known provider instance.
    fn contains_instance(&self, instance_id: &str) -> bool;
    /// Whether `(context, delegated)` may access `instance_id`.
    fn allows_instance(&self, context: &ContextId, delegated: bool, instance_id: &str) -> bool;
    /// Returns the uniquely owning context for `instance_id`, if any.
    fn provider_owner(&self, instance_id: &str) -> Option<ContextId>;
    /// Returns all configured provider instance IDs of `kind` (empty by default).
    fn kind_instances(&self, _kind: &str) -> Vec<String> {
        Vec::new()
    }
    /// Whether `(context, delegated)` may access a pool uniquely owned by `owner`.
    fn allows_owner_context(
        &self,
        context: &ContextId,
        delegated: bool,
        owner: &ContextId,
    ) -> bool {
        context == owner || (context.is_default() && !delegated)
    }
}

/// Hard byte ceiling for the serialized `compute-brief` row after context enrichment,
/// matching `sw-family-compute`'s `MAX_BRIEF_BYTES`.
pub(crate) const COMPUTE_BRIEF_MAX_BYTES: usize = 2048;

/// Filters `machines` / `machine-summary` / `endpoints` rows using `policy` when supplied:
/// 1. Drops rows on locally known provider instances that `(context, delegated)` cannot access
///    (including untagged rows).
/// 2. Keeps `row_ctx == None` or `row_ctx == Some(context)`.
/// 3. Keeps `row_ctx == Some(other_ctx)` ONLY when `!delegated` and the row is a stranded
///    cross-context orphan reclaimable by the provider's owning context (or `default`):
///    `!allows_instance(other_ctx, false, inst)` AND
///    `(provider_owner(inst) == Some(context) || context.is_default())`.
pub(crate) fn filter_rows_for_context_with_policy(
    rows: &mut Vec<Value>,
    context: &ContextId,
    delegated: bool,
    policy: Option<&dyn ContextViewPolicy>,
) {
    let want = context.as_str();
    rows.retain(|row| {
        let row_instance = row
            .pointer("/current/provider_instance")
            .or_else(|| row.get("provider_instance"))
            .or_else(|| row.pointer("/current/instance"))
            .or_else(|| row.get("instance"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let (Some(policy), Some(inst)) = (policy, row_instance)
            && policy.has_provider_bindings()
            && policy.contains_instance(inst)
            && !policy.allows_instance(context, delegated, inst)
        {
            return false;
        }

        let row_ctx = row
            .pointer("/current/context")
            .or_else(|| row.get("context"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match row_ctx {
            None => true,
            Some(ctx) if ctx == want => true,
            Some(other_raw) => {
                if delegated {
                    return false;
                }
                let (Some(policy), Some(inst)) = (policy, row_instance) else {
                    return false;
                };
                let Ok(other_ctx) = other_raw.parse::<ContextId>() else {
                    return false;
                };
                policy.contains_instance(inst)
                    && !policy.allows_instance(&other_ctx, false, inst)
                    && (policy.provider_owner(inst).as_ref() == Some(context)
                        || context.is_default())
            }
        }
    });
}

/// Hides inventory rows explicitly tagged with a Context other than `context` so
/// cross-context machines/endpoints never leak across Context boundaries, while
/// keeping legacy untagged (`context: null`) rows visible.
pub(crate) fn filter_rows_for_context(rows: &mut Vec<Value>, context: &ContextId) {
    filter_rows_for_context_with_policy(rows, context, false, None);
}

/// Enriches `compute-brief` `active_pools` entries with `owner_context` (when uniquely owned)
/// and `accessible` for `(context, delegated)`. When all non-`local_free` pools are inaccessible,
/// updates `sw dev up --provider ...` hints in `next_actions` to include `--context <owner>`.
pub(crate) fn enrich_compute_brief_for_context(
    rows: &mut [Value],
    context: &ContextId,
    delegated: bool,
    policy: &dyn ContextViewPolicy,
) {
    for row in rows {
        let Some(pools) = row.get_mut("active_pools").and_then(Value::as_array_mut) else {
            continue;
        };
        let mut remote_total = 0usize;
        let mut remote_accessible = 0usize;
        let mut first_remote_owner: Option<(String, String)> = None;
        for pool in pools.iter_mut() {
            let Some(obj) = pool.as_object_mut() else {
                continue;
            };
            let profile_ids: Vec<String> = obj
                .get("profiles")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| p.get("id").and_then(Value::as_str).map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let profiles_omitted = obj
                .get("profiles_omitted")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let kind = obj.get("kind").and_then(Value::as_str);
            let billing_model = obj.get("billing_model").and_then(Value::as_str);
            let pool_name = obj.get("pool").and_then(Value::as_str).map(str::to_owned);
            let pool_name_is_instance = |name: &str| {
                (kind != Some(name) || billing_model == Some("local_free"))
                    && policy.contains_instance(name)
            };
            let pre_owner: Option<ContextId> = obj
                .get("owner_context")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok());

            let (unique_owner, accessible, hint_instance): (
                Option<ContextId>,
                bool,
                Option<String>,
            ) = if let Some(pool_owner) = pre_owner {
                // Pre-truncation owner_context came from actual pool membership: evaluate
                // strictly against it and never scan kind_instances across accounts.
                let accessible = if !policy.has_provider_bindings() {
                    true
                } else if profiles_omitted == 0 && !profile_ids.is_empty() {
                    profile_ids
                        .iter()
                        .any(|id| policy.allows_instance(context, delegated, id))
                } else {
                    policy.allows_owner_context(context, delegated, &pool_owner)
                };
                let hint_inst = profile_ids
                    .first()
                    .cloned()
                    .or_else(|| pool_name.filter(|n| pool_name_is_instance(n)));
                (Some(pool_owner), accessible, hint_inst)
            } else if profiles_omitted == 0 {
                let mut instances: Vec<String> = profile_ids;
                if instances.is_empty()
                    && let Some(name) = pool_name.as_deref()
                    && pool_name_is_instance(name)
                {
                    instances.push(name.to_owned());
                }
                let owners: Vec<Option<ContextId>> = instances
                    .iter()
                    .map(|id| policy.provider_owner(id))
                    .collect();
                let unique = match owners.first() {
                    Some(Some(first)) if owners.iter().all(|o| o.as_ref() == Some(first)) => {
                        Some(first.clone())
                    }
                    _ => None,
                };
                let accessible = if !policy.has_provider_bindings() {
                    true
                } else if !instances.is_empty() {
                    instances
                        .iter()
                        .any(|id| policy.allows_instance(context, delegated, id))
                } else {
                    false
                };
                let hint_inst = instances.into_iter().next();
                (unique, accessible, hint_inst)
            } else {
                // Without pre-truncation owner_context and with omitted profiles, never scan
                // kind_instances across accounts or conflate kind with an instance ID.
                let accessible = if !policy.has_provider_bindings() {
                    true
                } else if !profile_ids.is_empty() {
                    profile_ids
                        .iter()
                        .any(|id| policy.allows_instance(context, delegated, id))
                } else {
                    false
                };
                let hint_inst = profile_ids.into_iter().next();
                (None, accessible, hint_inst)
            };

            if let Some(owner) = &unique_owner {
                obj.insert("owner_context".into(), json!(owner.as_str()));
            }
            obj.insert("accessible".into(), json!(accessible));
            let is_local = obj.get("billing_model").and_then(Value::as_str) == Some("local_free");
            if !is_local {
                remote_total += 1;
                if accessible {
                    remote_accessible += 1;
                } else if first_remote_owner.is_none()
                    && let Some(owner) = unique_owner
                    && let Some(inst) = hint_instance
                {
                    first_remote_owner = Some((inst, owner.as_str().to_owned()));
                }
            }
        }
        if remote_total > 0
            && remote_accessible == 0
            && let Some(actions) = row.get_mut("next_actions").and_then(Value::as_array_mut)
        {
            let (target_inst, target_owner) = first_remote_owner
                .as_ref()
                .map_or(("<instance>", "<owner>"), |(i, o)| (i.as_str(), o.as_str()));
            for action in actions {
                let Some(obj) = action.as_object_mut() else {
                    continue;
                };
                if let Some(cap) = obj.get("capability").and_then(Value::as_str)
                    && cap.starts_with("sw dev up --provider ")
                {
                    obj.insert(
                        "capability".into(),
                        json!(format!(
                            "sw --context {target_owner} dev up --provider {target_inst} && sw --context {target_owner} dev run -- <cmd> && sw --context {target_owner} dev down"
                        )),
                    );
                    if obj
                        .get("when")
                        .and_then(Value::as_str)
                        .is_some_and(|w| !w.is_empty())
                    {
                        obj.insert(
                            "when".into(),
                            json!(format!(
                                "Sync local git checkout remotely (requires --context {target_owner})"
                            )),
                        );
                    }
                }
            }
        }
        trim_enriched_compute_brief_to_budget(row, COMPUTE_BRIEF_MAX_BYTES);
    }
}

fn json_len(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |v| v.len())
}

/// Progressively trims an enriched `compute-brief` row so its serialized JSON stays at or below
/// `limit` bytes while preserving `owner_context` and `accessible` on remaining pools.
pub(crate) fn trim_enriched_compute_brief_to_budget(row: &mut Value, limit: usize) {
    if json_len(row) <= limit {
        return;
    }
    // 1. Strip `when` descriptions from `next_actions`.
    if let Some(actions) = row.get_mut("next_actions").and_then(Value::as_array_mut) {
        for action in actions {
            if let Some(obj) = action.as_object_mut() {
                obj.remove("when");
            }
        }
    }
    if json_len(row) <= limit {
        return;
    }
    // 2. Strip `payg_summary.note` and trim `payg_summary.instances`.
    if let Some(payg) = row.get_mut("payg_summary").and_then(Value::as_object_mut) {
        payg.remove("note");
    }
    if json_len(row) <= limit {
        return;
    }
    for max_inst in [4usize, 3, 0] {
        if let Some(payg) = row.get_mut("payg_summary").and_then(Value::as_object_mut) {
            if let Some(insts) = payg.get_mut("instances").and_then(Value::as_array_mut) {
                insts.truncate(max_inst);
            }
            if max_inst == 0 {
                payg.remove("instances");
            }
        }
        if json_len(row) <= limit {
            return;
        }
    }
    // 3. Trim trailing `profiles` entries from largest pools first while incrementing
    //    `profiles_omitted`, keeping `owner_context` and `accessible` intact.
    let pool_count = row
        .get("active_pools")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    for max_profiles in [4usize, 3, 2, 1, 0] {
        let mut order: Vec<(usize, usize)> = (0..pool_count)
            .filter_map(|i| {
                let len = row
                    .pointer(&format!("/active_pools/{i}/profiles"))
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                (len > max_profiles).then_some((len, i))
            })
            .collect();
        order.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (_, idx) in order {
            if let Some(obj) = row
                .get_mut("active_pools")
                .and_then(Value::as_array_mut)
                .and_then(|pools| pools.get_mut(idx))
                .and_then(Value::as_object_mut)
            {
                let dropped = obj
                    .get("profiles")
                    .and_then(Value::as_array)
                    .map_or(0, |p| p.len().saturating_sub(max_profiles));
                if dropped > 0 {
                    if let Some(arr) = obj.get_mut("profiles").and_then(Value::as_array_mut) {
                        arr.truncate(max_profiles);
                    }
                    if max_profiles == 0 {
                        obj.remove("profiles");
                    }
                    let omitted = obj
                        .get("profiles_omitted")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    obj.insert("profiles_omitted".into(), json!(omitted + dropped as u64));
                    if json_len(row) <= limit {
                        return;
                    }
                }
            }
        }
    }
    // 4. Trim `alerts`, then `next_actions`.
    for max_alerts in [3usize, 1, 0] {
        if let Some(alerts) = row.get_mut("alerts").and_then(Value::as_array_mut) {
            alerts.truncate(max_alerts);
        }
        if max_alerts == 0
            && let Some(obj) = row.as_object_mut()
        {
            obj.remove("alerts");
        }
        if json_len(row) <= limit {
            return;
        }
    }
    for max_actions in [3usize, 2, 1, 0] {
        if let Some(actions) = row.get_mut("next_actions").and_then(Value::as_array_mut) {
            actions.truncate(max_actions);
        }
        if max_actions == 0
            && let Some(obj) = row.as_object_mut()
        {
            obj.remove("next_actions");
        }
        if json_len(row) <= limit {
            return;
        }
    }
    // 5. Last-resort bound for extreme pool counts: drop optional metadata then trailing pools.
    if let Some(pools) = row.get_mut("active_pools").and_then(Value::as_array_mut) {
        for pool in pools.iter_mut() {
            if let Some(obj) = pool.as_object_mut() {
                obj.remove("account_scope");
                obj.remove("residency");
                obj.remove("starts_24h");
                obj.remove("running");
                obj.remove("available_mib");
            }
        }
    }
    if json_len(row) <= limit {
        return;
    }
    while json_len(row) > limit {
        let popped = row
            .get_mut("active_pools")
            .and_then(Value::as_array_mut)
            .is_some_and(|pools| pools.pop().is_some());
        if !popped {
            break;
        }
    }
}

/// Applies context-ownership row filtering and `compute-brief` enrichment when not reading
/// across `all_contexts`.
pub(crate) fn apply_context_view_policy(
    view_name: &str,
    rows: &mut [Value],
    context: &ContextId,
    delegated: bool,
    all_contexts: bool,
    policy: Option<&dyn ContextViewPolicy>,
) {
    if all_contexts {
        return;
    }
    if view_name == "compute-brief"
        && let Some(policy) = policy
    {
        enrich_compute_brief_for_context(rows, context, delegated, policy);
    }
}

/// Applies `filter_rows_for_context_with_policy` and `enrich_compute_brief_for_context` for one
/// non-`all_contexts` View page.
pub(crate) fn apply_view_context_rules(
    view_name: &str,
    rows: &mut Vec<Value>,
    context: &ContextId,
    delegated: bool,
    all_contexts: bool,
    policy: Option<&dyn ContextViewPolicy>,
) {
    if all_contexts {
        return;
    }
    if matches!(view_name, "machines" | "machine-summary" | "endpoints") {
        filter_rows_for_context_with_policy(rows, context, delegated, policy);
    }
    apply_context_view_policy(view_name, rows, context, delegated, all_contexts, policy);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Debug)]
    struct TestPolicy {
        owners: BTreeMap<String, ContextId>,
        shared: Vec<String>,
    }

    impl ContextViewPolicy for TestPolicy {
        fn has_provider_bindings(&self) -> bool {
            !self.owners.is_empty() || !self.shared.is_empty()
        }

        fn contains_instance(&self, instance_id: &str) -> bool {
            self.owners.contains_key(instance_id) || self.shared.iter().any(|s| s == instance_id)
        }

        fn allows_instance(&self, context: &ContextId, delegated: bool, instance_id: &str) -> bool {
            if let Some(owner) = self.owners.get(instance_id) {
                return context == owner || (context.is_default() && !delegated);
            }
            self.shared.iter().any(|s| s == instance_id)
        }

        fn provider_owner(&self, instance_id: &str) -> Option<ContextId> {
            self.owners.get(instance_id).cloned()
        }

        fn kind_instances(&self, kind: &str) -> Vec<String> {
            self.owners
                .keys()
                .chain(self.shared.iter())
                .filter(|id| id.starts_with(kind))
                .cloned()
                .collect()
        }
    }

    #[test]
    fn context_view_policy_filters_inaccessible_rows_and_exposes_reclaimable_orphans() {
        let default_ctx = ContextId::default();
        let ops: ContextId = "ops".parse().expect("ops");
        let work: ContextId = "work".parse().expect("work");
        let personal: ContextId = "personal".parse().expect("personal");
        let policy = TestPolicy {
            owners: BTreeMap::from([
                ("cloud-def".into(), default_ctx.clone()),
                ("cloud-ops".into(), ops.clone()),
            ]),
            shared: vec!["local".into()],
        };
        let seed = || {
            vec![
                json!({"current": {"machine": "cloud-def/orphan-def", "provider_instance": "cloud-def", "context": "work"}}),
                json!({"current": {"machine": "cloud-def/untagged-def", "provider_instance": "cloud-def"}}),
                json!({"current": {"machine": "cloud-ops/orphan-ops", "provider_instance": "cloud-ops", "context": "work"}}),
                json!({"current": {"machine": "local/active-work", "provider_instance": "local", "context": "work"}}),
            ]
        };
        let names = |rows: &[Value]| -> Vec<String> {
            rows.iter()
                .map(|r| r["current"]["machine"].as_str().unwrap().to_owned())
                .collect()
        };

        // Barred context (work): drops all cloud-def/* and cloud-ops/* rows (even untagged).
        let mut work_rows = seed();
        filter_rows_for_context_with_policy(&mut work_rows, &work, false, Some(&policy));
        assert_eq!(names(&work_rows), vec!["local/active-work"]);

        // Provider owner (ops): sees orphan-ops, never active-work or cloud-def/*.
        let mut ops_rows = seed();
        filter_rows_for_context_with_policy(&mut ops_rows, &ops, false, Some(&policy));
        assert_eq!(names(&ops_rows), vec!["cloud-ops/orphan-ops"]);

        // Default non-delegated: sees orphans + untagged on accessible providers, never active-work.
        let mut def_rows = seed();
        filter_rows_for_context_with_policy(&mut def_rows, &default_ctx, false, Some(&policy));
        assert_eq!(
            names(&def_rows),
            vec![
                "cloud-def/orphan-def",
                "cloud-def/untagged-def",
                "cloud-ops/orphan-ops",
            ]
        );

        // Default delegated: barred from cloud-ops/* and sees no cross-context orphans.
        let mut deleg_rows = seed();
        filter_rows_for_context_with_policy(&mut deleg_rows, &default_ctx, true, Some(&policy));
        assert_eq!(names(&deleg_rows), vec!["cloud-def/untagged-def"]);

        // Sibling on shared provider (personal): sees none of them.
        let mut personal_rows = seed();
        filter_rows_for_context_with_policy(&mut personal_rows, &personal, false, Some(&policy));
        assert!(personal_rows.is_empty());
    }

    #[test]
    fn compute_brief_enrichment_sets_owner_context_accessible_and_next_action_hint() {
        let default_ctx = ContextId::default();
        let work: ContextId = "work".parse().expect("work");
        let policy = TestPolicy {
            owners: BTreeMap::from([("cloud-def".into(), default_ctx.clone())]),
            shared: vec!["local".into()],
        };
        let mut rows = vec![json!({
            "active_pools": [
                {
                    "pool": "local",
                    "kind": "firecracker",
                    "billing_model": "local_free",
                    "profiles": [{"id": "local", "mem_mib": 16384}]
                },
                {
                    "pool": "cloud",
                    "kind": "cloud",
                    "billing_model": "included_pool",
                    "profiles": [{"id": "cloud-def", "mem_mib": 32768}]
                }
            ],
            "next_actions": [
                {"capability": "compute.advise.v1", "when": "Decide local vs remote"},
                {"capability": "sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down", "when": "Sync local git checkout remotely"}
            ]
        })];
        enrich_compute_brief_for_context(&mut rows, &work, false, &policy);
        let pools = rows[0]["active_pools"].as_array().unwrap();
        assert_eq!(pools[0]["accessible"], json!(true));
        assert!(pools[0].get("owner_context").is_none());
        assert_eq!(pools[1]["owner_context"], json!("default"));
        assert_eq!(pools[1]["accessible"], json!(false));
        let dev_action = &rows[0]["next_actions"][1];
        assert_eq!(
            dev_action["capability"],
            json!(
                "sw --context default dev up --provider cloud-def && sw --context default dev run -- <cmd> && sw --context default dev down"
            )
        );
        assert!(
            dev_action["when"]
                .as_str()
                .unwrap()
                .contains("--context default")
        );
    }

    #[test]
    fn compute_brief_never_unions_kind_instances_across_owners_when_profiles_omitted() {
        let default_ctx = ContextId::default();
        let ops: ContextId = "ops".parse().expect("ops");
        let policy = TestPolicy {
            owners: BTreeMap::from([
                ("boat-default".into(), default_ctx),
                ("boat-ops".into(), ops.clone()),
            ]),
            shared: Vec::new(),
        };
        // Two Boat accounts: boat-default (default, acct-a) has profiles truncated to [] with
        // pre-truncation owner_context="default"; boat-ops (ops, acct-b) belongs to ops.
        let mut rows = vec![json!({
            "active_pools": [
                {
                    "pool": "boat",
                    "account_scope": "acct-a",
                    "owner_context": "default",
                    "kind": "boat",
                    "billing_model": "included_pool",
                    "profiles": [],
                    "profiles_omitted": 1
                },
                {
                    "pool": "boat",
                    "account_scope": "acct-b",
                    "owner_context": "ops",
                    "kind": "boat",
                    "billing_model": "included_pool",
                    "profiles": [{"id": "boat-ops", "mem_mib": 16384}],
                    "profiles_omitted": 0
                },
                {
                    "pool": "boat",
                    "kind": "boat",
                    "billing_model": "included_pool",
                    "profiles_omitted": 2
                }
            ],
            "next_actions": [
                {"capability": "sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down", "when": "Sync local git checkout remotely"}
            ]
        })];
        enrich_compute_brief_for_context(&mut rows, &ops, false, &policy);
        let pools = rows[0]["active_pools"].as_array().unwrap();
        // boat-default stays owned by default and INACCESSIBLE to ops despite omitted profiles.
        assert_eq!(pools[0]["owner_context"], json!("default"));
        assert_eq!(pools[0]["accessible"], json!(false));
        // boat-ops stays owned by ops and accessible to ops.
        assert_eq!(pools[1]["owner_context"], json!("ops"));
        assert_eq!(pools[1]["accessible"], json!(true));
        // Missing pre-truncation owner_context with omitted profiles fails closed instead of
        // unioning unrelated Boat accounts.
        assert!(pools[2].get("owner_context").is_none());
        assert_eq!(pools[2]["accessible"], json!(false));
    }

    #[test]
    fn compute_brief_enforces_2048_byte_budget_after_enrichment_on_large_fleet() {
        let default_ctx = ContextId::default();
        let ops: ContextId = "ops".parse().expect("ops");
        let work: ContextId = "work".parse().expect("work");
        let mut owners = BTreeMap::new();
        let mut pools = Vec::new();
        for i in 0..24 {
            let kind = format!("pool{i:02}");
            let inst_a = format!("{kind}-a");
            let inst_b = format!("{kind}-b");
            let owner = if i % 2 == 0 { &default_ctx } else { &ops };
            owners.insert(inst_a.clone(), owner.clone());
            owners.insert(inst_b.clone(), owner.clone());
            pools.push(json!({
                "pool": kind,
                "kind": kind,
                "account_scope": format!("acct-long-scope-{i:02}"),
                "billing_model": "included_pool",
                "residency": "us",
                "running": "1/100",
                "starts_24h": "12/200",
                "profiles": [
                    {"id": inst_a, "mem_mib": 16384, "usd_h": 0.04},
                    {"id": inst_b, "mem_mib": 32768, "usd_h": 0.08}
                ]
            }));
        }
        let policy = TestPolicy {
            owners,
            shared: Vec::new(),
        };
        let mut rows = vec![json!({
            "host": {"band": "quiet", "cpu_load_ratio": 0.1, "mem_available_mib": 16384, "active_heavy_jobs": 0},
            "policy": {"auto_offload_tiers": ["included_pool"], "payg_requires_approval": true},
            "active_pools": pools,
            "alerts": ["quota_blocked: pool01-a", "quota_blocked: pool02-a", "starts_24h_exhausted: pool03-a", "starts_24h_exhausted: pool04-a"],
            "payg_summary": {
                "count": 6,
                "instances": ["p1 ($0.10/h, us)", "p2 ($0.20/h, eu)", "p3 ($0.30/h, us)", "p4 ($0.40/h, eu)", "p5 ($0.50/h, us)", "p6 ($0.60/h, eu)"],
                "note": "User approval required before PAYG spend; inspect placement.plan.v1."
            },
            "next_actions": [
                {"capability": "compute.advise.v1", "when": "Decide local vs remote"},
                {"capability": "sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down", "when": "Sync local git checkout remotely"}
            ]
        })];
        enrich_compute_brief_for_context(&mut rows, &work, false, &policy);
        let size = serde_json::to_vec(&rows[0]).unwrap().len();
        assert!(
            size <= COMPUTE_BRIEF_MAX_BYTES,
            "enriched compute-brief exceeded 2048 bytes: got {size}"
        );
        let remaining = rows[0]["active_pools"].as_array().unwrap();
        assert!(
            !remaining.is_empty(),
            "must retain pools with ownership metadata"
        );
        for pool in remaining {
            let kind = pool["kind"].as_str().unwrap();
            let idx: usize = kind.strip_prefix("pool").unwrap().parse().unwrap();
            let expected_owner = if idx.is_multiple_of(2) {
                "default"
            } else {
                "ops"
            };
            assert_eq!(pool["owner_context"], json!(expected_owner));
            assert_eq!(pool["accessible"], json!(false));
        }
    }

    #[test]
    fn compute_brief_does_not_conflate_kind_with_instance_or_cross_mix_owners() {
        let default_ctx = ContextId::default();
        let ops: ContextId = "ops".parse().expect("ops");
        // Coincidental instance literally named "boat" owned by ops, plus a default-owned pool.
        let policy = TestPolicy {
            owners: BTreeMap::from([
                ("boat".into(), ops.clone()),
                ("boat-default".into(), default_ctx.clone()),
            ]),
            shared: Vec::new(),
        };
        let make_rows = || {
            vec![json!({
                "active_pools": [
                    {
                        "pool": "boat",
                        "kind": "boat",
                        "billing_model": "included_pool",
                        "profiles": [],
                        "profiles_omitted": 1
                    },
                    {
                        "pool": "boat",
                        "kind": "boat",
                        "billing_model": "included_pool",
                        "profiles": [],
                        "profiles_omitted": 0
                    },
                    {
                        "pool": "boat",
                        "account_scope": "acct-def",
                        "owner_context": "default",
                        "kind": "boat",
                        "billing_model": "included_pool",
                        "profiles": [],
                        "profiles_omitted": 1
                    },
                    {
                        "pool": "boat",
                        "account_scope": "acct-ops",
                        "owner_context": "ops",
                        "kind": "boat",
                        "billing_model": "included_pool",
                        "profiles": [],
                        "profiles_omitted": 1
                    }
                ]
            })]
        };

        let mut ops_rows = make_rows();
        enrich_compute_brief_for_context(&mut ops_rows, &ops, false, &policy);
        let ops_pools = ops_rows[0]["active_pools"].as_array().unwrap();
        assert_eq!(ops_pools[0]["accessible"], json!(false));
        assert_eq!(ops_pools[1]["accessible"], json!(false));
        assert_eq!(ops_pools[2]["owner_context"], json!("default"));
        assert_eq!(ops_pools[2]["accessible"], json!(false));
        assert_eq!(ops_pools[3]["owner_context"], json!("ops"));
        assert_eq!(ops_pools[3]["accessible"], json!(true));

        let mut def_deleg_rows = make_rows();
        enrich_compute_brief_for_context(&mut def_deleg_rows, &default_ctx, true, &policy);
        let dd_pools = def_deleg_rows[0]["active_pools"].as_array().unwrap();
        assert_eq!(dd_pools[0]["accessible"], json!(false));
        assert_eq!(dd_pools[1]["accessible"], json!(false));
        assert_eq!(dd_pools[2]["accessible"], json!(true));
        assert_eq!(dd_pools[3]["accessible"], json!(false));

        let mut def_rows = make_rows();
        enrich_compute_brief_for_context(&mut def_rows, &default_ctx, false, &policy);
        let d_pools = def_rows[0]["active_pools"].as_array().unwrap();
        assert_eq!(d_pools[0]["accessible"], json!(false));
        assert_eq!(d_pools[1]["accessible"], json!(false));
        assert_eq!(d_pools[2]["accessible"], json!(true));
        assert_eq!(d_pools[3]["accessible"], json!(true));
    }
}
