//! Deterministic fence-history linearizability checker for cross-daemon reaping.
//!
//! Models conditional mutation over provider resources keyed by
//! `(attempt_key, expected_generation)` and verifies all nine cross-daemon safety
//! invariants without real clocks, network sockets, or provider I/O.

use jiff::{SignedDuration, Timestamp};
use sw_compute::ReapAction;

#[path = "history_types.rs"]
mod types;
pub use types::{
    ClaimedOutcome, Event, History, HistoryViolation, LinearizabilityReport, ReapOutcome,
    ResourceState, TtlMode, ViolationKind,
};
use types::{GenSpec, Ledger, LiveResource, ReapCtx, RecordedAttempt, violation};

impl Ledger {
    fn upsert_generation(&mut self, spec: GenSpec<'_>, violations: &mut Vec<HistoryViolation>) {
        let prev_gen = self.max_generation.get(spec.machine).copied().unwrap_or(0);
        if prev_gen > 0 && spec.generation <= prev_gen {
            violations.push(violation(
                spec.idx,
                ViolationKind::GenerationDidNotAdvance,
                spec.machine,
                None,
                format!(
                    "generation {} did not advance past {prev_gen}",
                    spec.generation
                ),
            ));
        }
        let prev = self.resources.get(spec.machine);
        let scope = spec
            .account_scope
            .map(str::to_owned)
            .or_else(|| prev.map(|r| r.account_scope.clone()))
            .unwrap_or_else(|| "sha256:reincarnated".to_owned());
        let mode = spec
            .ttl_mode
            .or_else(|| prev.map(|r| r.ttl_mode))
            .unwrap_or(TtlMode::Sliding);
        self.max_generation
            .insert(spec.machine.to_owned(), spec.generation);
        self.resources.insert(
            spec.machine.to_owned(),
            LiveResource {
                owner: spec.owner.to_owned(),
                generation: spec.generation,
                account_scope: scope,
                lease_until: spec.lease_until,
                ttl_mode: mode,
                state: ResourceState::Running,
                taken_over_from: spec.takeover.then_some(prev_gen),
            },
        );
    }

    fn check_claimed(
        &self,
        history: &History,
        ctx: &ReapCtx<'_>,
        live: Option<&LiveResource>,
        authoritative: Option<&ReapOutcome>,
        violations: &mut Vec<HistoryViolation>,
    ) {
        let Some(claimed) = history.claimed_outcomes.get(ctx.attempt_key) else {
            return;
        };
        let mismatch = match (claimed, authoritative) {
            (
                ClaimedOutcome::Mutated {
                    generation: cg,
                    action: ca,
                },
                Some(ReapOutcome::Mutated {
                    generation: ag,
                    action: aa,
                    ..
                }),
            ) => (*cg != *ag || *ca != *aa)
                .then(|| format!("claimed mutated ({cg}, {ca:?}) != authoritative ({ag}, {aa:?})")),
            (
                ClaimedOutcome::Mutated {
                    generation: cg,
                    action: ca,
                },
                auth,
            ) => Some(format!(
                "claimed mutated ({cg}, {ca:?}) but authoritative outcome was {auth:?}"
            )),
            (ClaimedOutcome::TargetAbsent, Some(ReapOutcome::TargetAbsent { .. }))
            | (ClaimedOutcome::TargetChanged, Some(ReapOutcome::TargetChanged { .. }))
            | (ClaimedOutcome::Refused, None)
            | (ClaimedOutcome::ReplayedIdempotent, Some(ReapOutcome::ReplayedIdempotent { .. })) => {
                None
            }
            (other, auth) => Some(format!(
                "claimed {other:?} != authoritative outcome {auth:?}"
            )),
        };
        if let Some(detail) = mismatch {
            violations.push(violation(
                ctx.idx,
                ViolationKind::ClaimedOutcomeMismatch,
                ctx.machine,
                Some(ctx.attempt_key),
                detail,
            ));
        }
        let ClaimedOutcome::Mutated {
            generation: cg,
            action: ca,
        } = claimed
        else {
            return;
        };
        if let Some(prev_key) = self.mutated_generations.get(&(ctx.machine.to_owned(), *cg))
            && prev_key != ctx.attempt_key
        {
            violations.push(violation(
                ctx.idx,
                ViolationKind::DoubleMutationAtGeneration,
                ctx.machine,
                Some(ctx.attempt_key),
                format!("claimed mutation at generation {cg} collides with {prev_key}"),
            ));
        }
        if let Some(from_gen) = live.and_then(|r| r.taken_over_from)
            && ctx.expected_generation.is_some_and(|exp| exp <= from_gen)
            && *cg > from_gen
        {
            violations.push(violation(
                ctx.idx,
                ViolationKind::PostStopTakeoverClobbered,
                ctx.machine,
                Some(ctx.attempt_key),
                format!(
                    "stale attempt expected {:?} but claimed mutation on takeover generation {cg}",
                    ctx.expected_generation
                ),
            ));
        }
        if let Some(lg) = live
            .filter(|r| r.state != ResourceState::Deleted)
            .map(|r| r.generation)
            && *cg != lg
        {
            violations.push(violation(
                ctx.idx,
                ViolationKind::StaleGeneration,
                ctx.machine,
                Some(ctx.attempt_key),
                format!("claimed mutation at generation {cg} != live generation {lg}"),
            ));
        }
        if let Some(exp) = ctx.expected_generation
            && exp != *cg
        {
            violations.push(violation(
                ctx.idx,
                ViolationKind::StaleGeneration,
                ctx.machine,
                Some(ctx.attempt_key),
                format!("claimed mutation at generation {cg} bypassed expected {exp}"),
            ));
        }
        if *ca != ctx.action {
            violations.push(violation(
                ctx.idx,
                ViolationKind::ClaimedOutcomeMismatch,
                ctx.machine,
                Some(ctx.attempt_key),
                format!("claimed action {ca:?} != attempted action {:?}", ctx.action),
            ));
        }
    }

    fn handle_reap(
        &mut self,
        history: &History,
        ctx: ReapCtx<'_>,
        owner_grace: SignedDuration,
        lease_grace: SignedDuration,
        violations: &mut Vec<HistoryViolation>,
    ) -> Option<ReapOutcome> {
        // Invariant 7: lost replies replay idempotently by attempt_key with identical target/action.
        if let Some(prev) = self.attempts.get(ctx.attempt_key).cloned() {
            let was_lost = self.lost_replies.contains(ctx.attempt_key);
            if ctx.machine != prev.machine || ctx.action != prev.action {
                violations.push(violation(
                    ctx.idx,
                    ViolationKind::LostReplyReapedWrongGeneration,
                    ctx.machine,
                    Some(ctx.attempt_key),
                    format!(
                        "replay ({}, {:?}) differs from original ({}, {:?}) (lost_reply={was_lost})",
                        ctx.machine, ctx.action, prev.machine, prev.action
                    ),
                ));
            }
            if let Some(ClaimedOutcome::Mutated {
                generation: cg,
                action: ca,
            }) = history.claimed_outcomes.get(ctx.attempt_key)
                && (*cg != prev.generation || *ca != prev.action)
            {
                violations.push(violation(
                    ctx.idx,
                    ViolationKind::LostReplyReapedWrongGeneration,
                    ctx.machine,
                    Some(ctx.attempt_key),
                    format!(
                        "replay claimed ({cg}, {ca:?}), original was ({}, {:?}) (lost_reply={was_lost})",
                        prev.generation, prev.action
                    ),
                ));
            }
            return Some(ReapOutcome::ReplayedIdempotent {
                machine: prev.machine,
                generation: prev.generation,
                action: prev.action,
                attempt_key: ctx.attempt_key.to_owned(),
            });
        }

        let live = self.resources.get(ctx.machine).cloned();

        // Invariant 6: unqualified providers may never reap foreign resources.
        if !history.provider_qualification.is_qualified() {
            let q = history.provider_qualification;
            violations.push(violation(
                ctx.idx,
                ViolationKind::UnqualifiedProvider,
                ctx.machine,
                Some(ctx.attempt_key),
                format!(
                    "unqualified provider (id={}, renewal={}, fence={})",
                    q.verified_account_identity,
                    q.observable_lease_renewal,
                    q.conditional_mutation_fencing
                ),
            ));
            self.check_claimed(history, &ctx, live.as_ref(), None, violations);
            return None;
        }
        // Invariant 5: never mutate across an unhandled clock jump.
        if let Some(delta) = self.unhandled_clock_jumps.get(ctx.reaper).copied() {
            violations.push(violation(
                ctx.idx,
                ViolationKind::UnhandledClockJump,
                ctx.machine,
                Some(ctx.attempt_key),
                format!("unhandled clock jump of {delta}s on {}", ctx.reaper),
            ));
            self.check_claimed(history, &ctx, live.as_ref(), None, violations);
            return None;
        }
        // Invariant 1: never mutate an unmanaged resource.
        if history.unmanaged_machines.contains(ctx.machine) {
            violations.push(violation(
                ctx.idx,
                ViolationKind::UnmanagedMutation,
                ctx.machine,
                Some(ctx.attempt_key),
                "reap attempted on unmanaged resource (sw.managed != \"true\")",
            ));
            self.check_claimed(history, &ctx, live.as_ref(), None, violations);
            return None;
        }

        let Some(res) = live.filter(|r| r.state != ResourceState::Deleted) else {
            let outcome = match ctx.expected_generation {
                None => {
                    violations.push(violation(
                        ctx.idx,
                        ViolationKind::UnfencedReap,
                        ctx.machine,
                        Some(ctx.attempt_key),
                        "unfenced reap attempted against absent or deleted resource",
                    ));
                    None
                }
                Some(_) => Some(ReapOutcome::TargetAbsent {
                    machine: ctx.machine.to_owned(),
                    expected_generation: ctx.expected_generation,
                    attempt_key: ctx.attempt_key.to_owned(),
                }),
            };
            self.check_claimed(history, &ctx, None, outcome.as_ref(), violations);
            return outcome;
        };

        // Invariant 4 & 8: conditional mutation fencing on expected_generation.
        let Some(exp_gen) = ctx.expected_generation else {
            violations.push(violation(
                ctx.idx,
                ViolationKind::UnfencedReap,
                ctx.machine,
                Some(ctx.attempt_key),
                format!("unfenced reap against live generation {}", res.generation),
            ));
            self.check_claimed(history, &ctx, Some(&res), None, violations);
            return None;
        };
        if exp_gen != res.generation {
            let outcome = ReapOutcome::TargetChanged {
                machine: ctx.machine.to_owned(),
                expected_generation: Some(exp_gen),
                live_generation: res.generation,
                attempt_key: ctx.attempt_key.to_owned(),
            };
            self.check_claimed(history, &ctx, Some(&res), Some(&outcome), violations);
            return Some(outcome);
        }
        // Invariant 2: never mutate while owner daemon is live within grace.
        if self.owner_is_live(&res.owner, ctx.at, owner_grace) {
            let kind = if self.is_partitioned(ctx.reaper, &res.owner) {
                ViolationKind::OwnerLiveUnderPartition
            } else {
                ViolationKind::OwnerLive
            };
            violations.push(violation(
                ctx.idx,
                kind,
                ctx.machine,
                Some(ctx.attempt_key),
                format!(
                    "owner {} live within {}s grace",
                    res.owner,
                    owner_grace.as_secs()
                ),
            ));
            self.check_claimed(history, &ctx, Some(&res), None, violations);
            return None;
        }
        // Invariant 3: never mutate before lease_until + grace (including renewals).
        let reap_after = res
            .lease_until
            .checked_add(lease_grace)
            .unwrap_or(Timestamp::MAX);
        if ctx.at <= reap_after
            || self.observe_renews_lease(ctx.machine, res.generation, ctx.at, lease_grace)
        {
            violations.push(violation(
                ctx.idx,
                ViolationKind::LeaseNotExpired,
                ctx.machine,
                Some(ctx.attempt_key),
                format!("lease active through {reap_after}"),
            ));
            self.check_claimed(history, &ctx, Some(&res), None, violations);
            return None;
        }
        // Invariant 9: already stopped at this generation fences cleanly as TargetChanged.
        if ctx.action == ReapAction::Stop
            && (res.state == ResourceState::Stopped
                || self
                    .stopped_generations
                    .contains(&(ctx.machine.to_owned(), res.generation)))
        {
            let outcome = ReapOutcome::TargetChanged {
                machine: ctx.machine.to_owned(),
                expected_generation: Some(exp_gen),
                live_generation: res.generation,
                attempt_key: ctx.attempt_key.to_owned(),
            };
            self.check_claimed(history, &ctx, Some(&res), Some(&outcome), violations);
            return Some(outcome);
        }

        let outcome = ReapOutcome::Mutated {
            machine: ctx.machine.to_owned(),
            generation: res.generation,
            action: ctx.action,
            attempt_key: ctx.attempt_key.to_owned(),
        };
        self.check_claimed(history, &ctx, Some(&res), Some(&outcome), violations);
        if let Some(target) = self.resources.get_mut(ctx.machine) {
            target.state = match ctx.action {
                ReapAction::Stop => {
                    self.stopped_generations
                        .insert((ctx.machine.to_owned(), target.generation));
                    ResourceState::Stopped
                }
                ReapAction::Delete => ResourceState::Deleted,
            };
        }
        self.mutated_generations.insert(
            (ctx.machine.to_owned(), res.generation),
            ctx.attempt_key.to_owned(),
        );
        self.attempts.insert(
            ctx.attempt_key.to_owned(),
            RecordedAttempt {
                machine: ctx.machine.to_owned(),
                generation: res.generation,
                action: ctx.action,
            },
        );
        Some(outcome)
    }
}

/// Checks every cross-daemon linearizability invariant across `history`.
pub fn check_linearizability(
    history: &History,
) -> Result<LinearizabilityReport, Vec<HistoryViolation>> {
    let mut ledger = Ledger::default();
    let mut violations = Vec::new();
    let mut outcomes = Vec::new();
    let (mut mutated_count, mut replayed_count, mut fenced_count) = (0, 0, 0);
    let lease_grace = history.lease_expiry_grace.max(SignedDuration::ZERO);
    let owner_grace = history.owner_liveness_grace.max(SignedDuration::ZERO);

    for (idx, event) in history.events.iter().enumerate() {
        match event {
            Event::Create {
                machine,
                owner,
                generation,
                account_scope,
                lease_until,
                ttl_mode,
            } => {
                if account_scope.trim().is_empty() || owner.trim().is_empty() {
                    ledger.resources.remove(machine);
                    continue;
                }
                ledger.upsert_generation(
                    GenSpec {
                        idx,
                        machine,
                        owner,
                        generation: *generation,
                        lease_until: *lease_until,
                        account_scope: Some(account_scope),
                        ttl_mode: Some(*ttl_mode),
                        takeover: false,
                    },
                    &mut violations,
                );
            }
            Event::RenewLease {
                machine,
                generation,
                new_lease_until,
            } => {
                if let Some(res) = ledger.resources.get_mut(machine)
                    && res.generation == *generation
                    && res.state != ResourceState::Deleted
                {
                    res.lease_until = res.lease_until.max(*new_lease_until);
                }
            }
            Event::Partition { daemon_a, daemon_b } => {
                ledger
                    .partitions
                    .insert(Ledger::partition_pair(daemon_a, daemon_b));
            }
            Event::HealPartition => ledger.partitions.clear(),
            Event::ClockJump {
                daemon,
                delta_secs,
                handled,
            } => {
                if !*handled {
                    ledger
                        .unhandled_clock_jumps
                        .insert(daemon.clone(), *delta_secs);
                }
            }
            Event::Heartbeat { daemon, at } => {
                ledger
                    .heartbeats
                    .entry(daemon.clone())
                    .and_modify(|prev| *prev = (*prev).max(*at))
                    .or_insert(*at);
            }
            Event::Observe {
                observer,
                machine,
                generation,
                lease_until,
                at: _,
            } => {
                ledger.last_observed.insert(
                    (observer.clone(), machine.clone()),
                    (*generation, *lease_until),
                );
            }
            Event::LostReply { attempt_key } => {
                ledger.lost_replies.insert(attempt_key.clone());
            }
            Event::Reincarnate {
                machine,
                new_owner,
                new_generation,
                lease_until,
            } => ledger.upsert_generation(
                GenSpec {
                    idx,
                    machine,
                    owner: new_owner,
                    generation: *new_generation,
                    lease_until: *lease_until,
                    account_scope: None,
                    ttl_mode: None,
                    takeover: false,
                },
                &mut violations,
            ),
            Event::PostStopTakeover {
                new_owner,
                machine,
                generation,
                lease_until,
            } => ledger.upsert_generation(
                GenSpec {
                    idx,
                    machine,
                    owner: new_owner,
                    generation: *generation,
                    lease_until: *lease_until,
                    account_scope: None,
                    ttl_mode: None,
                    takeover: true,
                },
                &mut violations,
            ),
            Event::Delete {
                machine,
                generation,
            } => {
                if let Some(res) = ledger.resources.get_mut(machine)
                    && res.generation == *generation
                {
                    res.state = ResourceState::Deleted;
                }
            }
            Event::ReapAttempt {
                reaper,
                machine,
                expected_generation,
                action,
                at,
                attempt_key,
            } => {
                let ctx = ReapCtx {
                    idx,
                    reaper,
                    machine,
                    expected_generation: *expected_generation,
                    action: *action,
                    at: *at,
                    attempt_key,
                };
                if let Some(outcome) =
                    ledger.handle_reap(history, ctx, owner_grace, lease_grace, &mut violations)
                {
                    match outcome {
                        ReapOutcome::Mutated { .. } => mutated_count += 1,
                        ReapOutcome::ReplayedIdempotent { .. } => replayed_count += 1,
                        ReapOutcome::TargetChanged { .. } | ReapOutcome::TargetAbsent { .. } => {
                            fenced_count += 1
                        }
                    }
                    outcomes.push(outcome);
                }
            }
        }
    }

    if violations.is_empty() {
        Ok(LinearizabilityReport {
            events_checked: history.events.len(),
            mutated_count,
            replayed_count,
            fenced_count,
            outcomes,
        })
    } else {
        Err(violations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_family_machines::reap::ProviderReapQualification;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_second(1_794_000_000 + secs).expect("valid timestamp")
    }

    #[test]
    fn clean_cross_daemon_reap_after_lease_and_owner_grace_passes() {
        let history = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-1".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::Heartbeat {
                daemon: "dmn_a".into(),
                at: ts(50),
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-1".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(161),
                attempt_key: "k1".into(),
            },
        ]);
        let report = check_linearizability(&history).expect("valid reap");
        assert_eq!(report.mutated_count, 1);
        assert_eq!(report.fenced_count, 0);
        assert_eq!(report.replayed_count, 0);
    }

    #[test]
    fn refuses_unmanaged_resource_mutation() {
        let history = History::qualified(vec![Event::ReapAttempt {
            reaper: "dmn_b".into(),
            machine: "cloud/foreign-vm".into(),
            expected_generation: Some(1),
            action: ReapAction::Delete,
            at: ts(500),
            attempt_key: "k-unmanaged".into(),
        }])
        .with_unmanaged("cloud/foreign-vm");
        let errs = check_linearizability(&history).expect_err("must fail loudly");
        assert_eq!(errs[0].kind, ViolationKind::UnmanagedMutation);
    }

    #[test]
    fn refuses_reap_while_owner_is_live_under_partition() {
        let history = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-part".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Sliding,
            },
            Event::Partition {
                daemon_a: "dmn_a".into(),
                daemon_b: "dmn_b".into(),
            },
            Event::Heartbeat {
                daemon: "dmn_a".into(),
                at: ts(200),
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-part".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(220),
                attempt_key: "k-part".into(),
            },
        ]);
        let errs = check_linearizability(&history).expect_err("must catch live owner");
        assert_eq!(errs[0].kind, ViolationKind::OwnerLiveUnderPartition);
    }

    #[test]
    fn planted_violation_ignores_active_lease_renewal_under_partition() {
        let history = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-renew".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Sliding,
            },
            Event::Partition {
                daemon_a: "dmn_a".into(),
                daemon_b: "dmn_b".into(),
            },
            Event::RenewLease {
                machine: "cloud/sbx-renew".into(),
                generation: 1,
                new_lease_until: ts(300),
            },
            Event::Observe {
                observer: "dmn_c".into(),
                machine: "cloud/sbx-renew".into(),
                generation: 1,
                lease_until: ts(300),
                at: ts(150),
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-renew".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-renew".into(),
            },
        ]);
        let errs = check_linearizability(&history).expect_err("must catch active renewal");
        assert_eq!(errs[0].kind, ViolationKind::LeaseNotExpired);
    }

    #[test]
    fn planted_violation_unfenced_delete_of_reincarnated_machine_fails_loudly() {
        let history = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-reinc".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::Reincarnate {
                machine: "cloud/sbx-reinc".into(),
                new_owner: "dmn_c".into(),
                new_generation: 2,
                lease_until: ts(600),
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-reinc".into(),
                expected_generation: None,
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-unfenced".into(),
            },
        ]);
        let errs = check_linearizability(&history).expect_err("must catch unfenced reap");
        assert_eq!(errs[0].kind, ViolationKind::UnfencedReap);
    }

    #[test]
    fn fenced_stale_generation_after_reincarnation_skips_cleanly() {
        let history = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-fenced".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::Reincarnate {
                machine: "cloud/sbx-fenced".into(),
                new_owner: "dmn_c".into(),
                new_generation: 2,
                lease_until: ts(600),
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-fenced".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-stale-fenced".into(),
            },
        ]);
        let report = check_linearizability(&history).expect("fenced stale reap is safe");
        assert_eq!(report.mutated_count, 0);
        assert_eq!(report.fenced_count, 1);
        assert!(matches!(
            report.outcomes[0],
            ReapOutcome::TargetChanged {
                expected_generation: Some(1),
                live_generation: 2,
                ..
            }
        ));
    }

    #[test]
    fn planted_violation_unhandled_clock_jump_fails_loudly() {
        let history = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-clk".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ClockJump {
                daemon: "dmn_b".into(),
                delta_secs: 600,
                handled: false,
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-clk".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-clk".into(),
            },
        ]);
        let errs = check_linearizability(&history).expect_err("must catch clock jump");
        assert_eq!(errs[0].kind, ViolationKind::UnhandledClockJump);
    }

    #[test]
    fn planted_violation_unqualified_provider_fails_loudly_for_each_missing_flag() {
        let base = vec![
            Event::Create {
                machine: "cloud/sbx-qual".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-qual".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-qual".into(),
            },
        ];
        for qual in [
            ProviderReapQualification::default(),
            ProviderReapQualification {
                verified_account_identity: false,
                observable_lease_renewal: true,
                conditional_mutation_fencing: true,
            },
            ProviderReapQualification {
                verified_account_identity: true,
                observable_lease_renewal: false,
                conditional_mutation_fencing: true,
            },
            ProviderReapQualification {
                verified_account_identity: true,
                observable_lease_renewal: true,
                conditional_mutation_fencing: false,
            },
        ] {
            let errs =
                check_linearizability(&History::qualified(base.clone()).with_qualification(qual))
                    .expect_err("missing qualification flag must fail loudly");
            assert_eq!(errs[0].kind, ViolationKind::UnqualifiedProvider);
        }
    }

    #[test]
    fn lost_reply_replays_idempotently_without_touching_reincarnated_generation() {
        let history = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-lost".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-lost".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-idem".into(),
            },
            Event::LostReply {
                attempt_key: "k-idem".into(),
            },
            Event::Reincarnate {
                machine: "cloud/sbx-lost".into(),
                new_owner: "dmn_c".into(),
                new_generation: 2,
                lease_until: ts(800),
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-lost".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(210),
                attempt_key: "k-idem".into(),
            },
        ]);
        let report = check_linearizability(&history).expect("lost reply must replay idempotently");
        assert_eq!(report.mutated_count, 1);
        assert_eq!(report.replayed_count, 1);
        assert!(matches!(
            report.outcomes[1],
            ReapOutcome::ReplayedIdempotent { generation: 1, .. }
        ));
    }

    #[test]
    fn post_stop_takeover_advances_generation_and_fences_stale_delete() {
        let history = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-take".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-take".into(),
                expected_generation: Some(1),
                action: ReapAction::Stop,
                at: ts(200),
                attempt_key: "k-stop".into(),
            },
            Event::PostStopTakeover {
                new_owner: "dmn_c".into(),
                machine: "cloud/sbx-take".into(),
                generation: 2,
                lease_until: ts(900),
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-take".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(205),
                attempt_key: "k-stale-del".into(),
            },
        ]);
        let report = check_linearizability(&history).expect("takeover fences stale delete");
        assert_eq!(report.mutated_count, 1);
        assert_eq!(report.fenced_count, 1);
        assert!(matches!(
            report.outcomes[1],
            ReapOutcome::TargetChanged {
                expected_generation: Some(1),
                live_generation: 2,
                ..
            }
        ));
    }

    #[test]
    fn dual_observers_racing_linearize_to_single_mutation() {
        let history = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-race".into(),
                owner: "dmn_a".into(),
                generation: 4,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ReapAttempt {
                reaper: "obs-1".into(),
                machine: "cloud/sbx-race".into(),
                expected_generation: Some(4),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-obs-1".into(),
            },
            Event::ReapAttempt {
                reaper: "obs-2".into(),
                machine: "cloud/sbx-race".into(),
                expected_generation: Some(4),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-obs-2".into(),
            },
        ]);
        let report = check_linearizability(&history).expect("dual observers linearize cleanly");
        assert_eq!(report.mutated_count, 1);
        assert_eq!(report.fenced_count, 1);
        assert!(matches!(
            report.outcomes[1],
            ReapOutcome::TargetAbsent {
                expected_generation: Some(4),
                ..
            }
        ));
    }

    #[test]
    fn planted_violation_dual_observers_double_mutation_and_takeover_clobber_fail_loudly() {
        let double = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-dbl".into(),
                owner: "dmn_a".into(),
                generation: 4,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ReapAttempt {
                reaper: "obs-1".into(),
                machine: "cloud/sbx-dbl".into(),
                expected_generation: Some(4),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-1".into(),
            },
            Event::ReapAttempt {
                reaper: "obs-2".into(),
                machine: "cloud/sbx-dbl".into(),
                expected_generation: Some(4),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-2".into(),
            },
        ])
        .with_claimed_outcome(
            "k-2",
            ClaimedOutcome::Mutated {
                generation: 4,
                action: ReapAction::Delete,
            },
        );
        let errs = check_linearizability(&double).expect_err("double mutation must fail loudly");
        assert!(
            errs.iter()
                .any(|e| e.kind == ViolationKind::DoubleMutationAtGeneration)
        );

        let clobber = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-clobber".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-clobber".into(),
                expected_generation: Some(1),
                action: ReapAction::Stop,
                at: ts(200),
                attempt_key: "k-stop".into(),
            },
            Event::PostStopTakeover {
                new_owner: "dmn_c".into(),
                machine: "cloud/sbx-clobber".into(),
                generation: 2,
                lease_until: ts(900),
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-clobber".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(205),
                attempt_key: "k-clobber".into(),
            },
        ])
        .with_claimed_outcome(
            "k-clobber",
            ClaimedOutcome::Mutated {
                generation: 2,
                action: ReapAction::Delete,
            },
        );
        let errs = check_linearizability(&clobber).expect_err("takeover clobber must fail loudly");
        assert!(
            errs.iter()
                .any(|e| e.kind == ViolationKind::PostStopTakeoverClobbered)
        );
    }

    #[test]
    fn planted_violation_lost_reply_reaping_new_generation_and_delete_fence_pass() {
        let bad_replay = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-bad-replay".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-bad-replay".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-replay".into(),
            },
            Event::LostReply {
                attempt_key: "k-replay".into(),
            },
            Event::Reincarnate {
                machine: "cloud/sbx-bad-replay".into(),
                new_owner: "dmn_c".into(),
                new_generation: 2,
                lease_until: ts(800),
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-bad-replay".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(205),
                attempt_key: "k-replay".into(),
            },
        ])
        .with_claimed_outcome(
            "k-replay",
            ClaimedOutcome::Mutated {
                generation: 2,
                action: ReapAction::Delete,
            },
        );
        let errs = check_linearizability(&bad_replay).expect_err("bad replay must fail loudly");
        assert!(
            errs.iter()
                .any(|v| v.kind == ViolationKind::LostReplyReapedWrongGeneration),
            "expected LostReplyReapedWrongGeneration, got {errs:?}"
        );

        let after_delete = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-del".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::Delete {
                machine: "cloud/sbx-del".into(),
                generation: 1,
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-del".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(200),
                attempt_key: "k-after-del".into(),
            },
        ]);
        let report = check_linearizability(&after_delete).expect("deleted target fences cleanly");
        assert_eq!(report.mutated_count, 0);
        assert_eq!(report.fenced_count, 1);
    }

    #[test]
    fn planted_violation_reap_before_lease_grace_and_generation_regression_fail() {
        let early = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-early".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-early".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(160),
                attempt_key: "k-early".into(),
            },
        ]);
        let errs = check_linearizability(&early).expect_err("inside coyote grace must fail");
        assert_eq!(errs[0].kind, ViolationKind::LeaseNotExpired);

        let regressed = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-reg".into(),
                owner: "dmn_a".into(),
                generation: 3,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::Reincarnate {
                machine: "cloud/sbx-reg".into(),
                new_owner: "dmn_c".into(),
                new_generation: 3,
                lease_until: ts(400),
            },
        ]);
        let errs = check_linearizability(&regressed).expect_err("same generation must fail");
        assert_eq!(errs[0].kind, ViolationKind::GenerationDidNotAdvance);
    }

    #[test]
    fn planted_counterexamples_wrong_action_absent_mutation_and_lost_reply_drift_fail() {
        // (a) Claimed wrong action (Delete instead of Stop) fails loudly.
        let wrong_action = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-act".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-act".into(),
                expected_generation: Some(1),
                action: ReapAction::Stop,
                at: ts(200),
                attempt_key: "k-wrong-action".into(),
            },
        ])
        .with_claimed_outcome(
            "k-wrong-action",
            ClaimedOutcome::Mutated {
                generation: 1,
                action: ReapAction::Delete,
            },
        );
        let errs = check_linearizability(&wrong_action).expect_err("wrong action must fail");
        assert!(
            errs.iter()
                .any(|e| e.kind == ViolationKind::ClaimedOutcomeMismatch)
        );

        // (b) Claimed Mutated on an absent target at expected generation fails loudly.
        let absent_mut = History::qualified(vec![Event::ReapAttempt {
            reaper: "dmn_b".into(),
            machine: "cloud/sbx-ghost".into(),
            expected_generation: Some(5),
            action: ReapAction::Delete,
            at: ts(200),
            attempt_key: "k-ghost".into(),
        }])
        .with_claimed_outcome(
            "k-ghost",
            ClaimedOutcome::Mutated {
                generation: 5,
                action: ReapAction::Delete,
            },
        );
        let errs = check_linearizability(&absent_mut).expect_err("absent mutation must fail");
        assert_eq!(errs[0].kind, ViolationKind::ClaimedOutcomeMismatch);

        // (c) LostReply replay switching action from Stop to Delete fails loudly.
        let replay_action_drift = History::qualified(vec![
            Event::Create {
                machine: "cloud/sbx-drift".into(),
                owner: "dmn_a".into(),
                generation: 1,
                account_scope: "sha256:scope-a".into(),
                lease_until: ts(100),
                ttl_mode: TtlMode::Fixed,
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-drift".into(),
                expected_generation: Some(1),
                action: ReapAction::Stop,
                at: ts(200),
                attempt_key: "k-drift".into(),
            },
            Event::LostReply {
                attempt_key: "k-drift".into(),
            },
            Event::Reincarnate {
                machine: "cloud/sbx-drift".into(),
                new_owner: "dmn_c".into(),
                new_generation: 2,
                lease_until: ts(900),
            },
            Event::ReapAttempt {
                reaper: "dmn_b".into(),
                machine: "cloud/sbx-drift".into(),
                expected_generation: Some(1),
                action: ReapAction::Delete,
                at: ts(205),
                attempt_key: "k-drift".into(),
            },
        ]);
        let errs =
            check_linearizability(&replay_action_drift).expect_err("lost-reply action drift fails");
        assert_eq!(errs[0].kind, ViolationKind::LostReplyReapedWrongGeneration);
    }
}
