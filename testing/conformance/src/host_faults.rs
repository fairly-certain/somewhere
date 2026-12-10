//! The host-fault suite of the bundle conformance matrix ([`crate::bundle_matrix`]): faults the
//! host injects into a surface's bundle, judged by invariants I1 and I5 of
//! bundle-role-call-resilience-plan.md.
//!
//! A [`HostFaultSuite`] is implemented by a harness that owns the host's internals (the
//! module host's start, its signature gate, a surface's session and its Context-scoped
//! registry) for one surface. It injects each fault and reports what it observed. The checks
//! here judge those observations, so every surface is held to the same invariants. Host faults
//! stay in Somewhere's own suites: they need the daemon's internals, which an external pack's
//! conformance run never sees.

use std::future::Future;
use std::time::Duration;

use crate::bundle_matrix::{BundleSurface, CellResult, HostFaultCase, Suite};

/// The reason a start takes when the executable's digest is not the install record's.
pub const DIGEST_REASON: &str = "SW_EXTENSION_DIGEST";
/// The reason a start takes when a bundle's signature does not hold.
pub const SIGNATURE_REASON: &str = "SW_EXTENSION_SIGNATURE";
/// The reason an authoritative promotion takes when its signature does not hold.
pub const PROMOTION_REASON: &str = "SW_MODULE_UPGRADE_PROMOTION_REFUSED";
/// I1: how long a refused start, or a call to a bundle that cannot serve, may take.
pub const FAST_REFUSAL: Duration = Duration::from_secs(1);
/// How long a call may take to fail once its process is killed.
pub const KILLED_CALL: Duration = Duration::from_secs(2);

/// What a start the host refused looked like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRefusal {
    /// What was wrong with the bundle, such as `missing bundle.sig`.
    pub variant: String,
    /// The refusal's text, which names its reason.
    pub refusal: String,
    pub elapsed: Duration,
    /// Whether a process was spawned for the refused start.
    pub spawned: bool,
    /// How many times the host restarted the bundle after the refusal.
    pub restarts: u32,
}

/// What a call whose process was killed mid-call looked like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KilledCall {
    /// The call's error, or `None` when it answered.
    pub error: Option<String>,
    /// From the kill to the call's end.
    pub after_kill: Duration,
    /// Whether the process's private directory is gone after the host cleaned up.
    pub cleaned_up: bool,
    /// Whether every call place was free again after the call failed.
    pub permits_released: bool,
}

/// What a healthy Context A and a broken Context B of the same bundle looked like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextIsolation {
    /// Context A's answer, or its error.
    pub healthy: Result<String, String>,
    /// Context B's call: its refusal, or `Ok` when it answered.
    pub broken: Result<String, String>,
    pub broken_elapsed: Duration,
    /// Every Context the healthy process or session observed.
    pub healthy_saw_contexts: Vec<String>,
    /// The healthy Context's name and the broken Context's name.
    pub contexts: (String, String),
    /// Whether Context A still serves after Context B's failure.
    pub healthy_still_serving: bool,
}

/// What a serving v2 looked like after v1's late failure arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LateFailure {
    pub v1_generation: String,
    pub v2_generation: String,
    /// Whether the late v1 failure changed the session's state.
    pub late_failure_applied: bool,
    /// Whether v2 still serves after v1's failure.
    pub v2_serving: bool,
    /// The Generation that answered the call made after the late failure.
    pub answered_by: Result<String, String>,
}

/// A harness that injects each host fault into one surface's real fixture bundle.
pub trait HostFaultSuite: Sync {
    fn surface(&self) -> BundleSurface;
    fn digest_mismatch(&self) -> impl Future<Output = Result<StartRefusal, String>> + Send;
    /// One refusal for each variant, at least a missing and an unreadable `bundle.sig`.
    fn signature_refusal(&self) -> impl Future<Output = Result<Vec<StartRefusal>, String>> + Send;
    fn kill_mid_call(&self) -> impl Future<Output = Result<KilledCall, String>> + Send;
    fn multi_context_isolation(
        &self,
    ) -> impl Future<Output = Result<ContextIsolation, String>> + Send;
    fn late_v1_failure_after_v2_attach(
        &self,
    ) -> impl Future<Output = Result<LateFailure, String>> + Send;
}

fn refused_with(obs: &StartRefusal, reasons: &[&str]) -> Result<(), String> {
    if !reasons.iter().any(|r| obs.refusal.contains(r)) {
        return Err(format!(
            "{}: refusal does not name {reasons:?}: {}",
            obs.variant, obs.refusal
        ));
    }
    if obs.spawned {
        return Err(format!("{}: a process was spawned", obs.variant));
    }
    if obs.restarts != 0 {
        return Err(format!("{}: restarted {} times", obs.variant, obs.restarts));
    }
    if obs.elapsed >= FAST_REFUSAL {
        return Err(format!(
            "{}: refused after {:?}, not within {FAST_REFUSAL:?}",
            obs.variant, obs.elapsed
        ));
    }
    Ok(())
}

/// I1: refused within 1 s with `SW_EXTENSION_DIGEST`, nothing spawned, no restart.
pub fn check_digest_mismatch(obs: &StartRefusal) -> Result<(), String> {
    refused_with(obs, &[DIGEST_REASON])
}

/// I5: every signature variant refused with `SW_EXTENSION_SIGNATURE` (or a promotion refusal).
pub fn check_signature_refusal(obs: &[StartRefusal]) -> Result<(), String> {
    if obs.len() < 2 {
        return Err(format!(
            "{} signature variants exercised; missing and unreadable are required",
            obs.len()
        ));
    }
    for o in obs {
        refused_with(o, &[SIGNATURE_REASON, PROMOTION_REASON])?;
    }
    Ok(())
}

/// The call fails (never answers, never hangs) within [`KILLED_CALL`] of the kill, and the
/// host leaves no directory or held permit behind.
pub fn check_kill_mid_call(obs: &KilledCall) -> Result<(), String> {
    if obs.error.is_none() {
        return Err("the call answered although its process was killed".into());
    }
    if obs.after_kill >= KILLED_CALL {
        return Err(format!(
            "the call took {:?} to fail after the kill, not within {KILLED_CALL:?}",
            obs.after_kill
        ));
    }
    if !obs.cleaned_up {
        return Err("the killed process's private directory was left behind".into());
    }
    if !obs.permits_released {
        return Err("a call place stayed held after the killed call failed".into());
    }
    Ok(())
}

/// Context B's failure refuses fast and names `SW_EXTENSION_DIGEST`; Context A answers, still
/// serves, and never observes Context B.
pub fn check_multi_context_isolation(obs: &ContextIsolation) -> Result<(), String> {
    let (healthy, broken) = &obs.contexts;
    if let Err(e) = &obs.healthy {
        return Err(format!("Context {healthy} did not answer: {e}"));
    }
    match &obs.broken {
        Ok(answer) => return Err(format!("Context {broken} answered: {answer}")),
        Err(e) if !e.contains(DIGEST_REASON) => {
            return Err(format!(
                "Context {broken}'s refusal names no {DIGEST_REASON}: {e}"
            ));
        }
        Err(_) => {}
    }
    if obs.broken_elapsed >= FAST_REFUSAL {
        return Err(format!(
            "Context {broken} refused after {:?}, not within {FAST_REFUSAL:?}",
            obs.broken_elapsed
        ));
    }
    if obs.healthy_saw_contexts.iter().any(|c| c == broken) {
        return Err(format!("Context {healthy} observed Context {broken}"));
    }
    if !obs.healthy_still_serving {
        return Err(format!(
            "Context {healthy} stopped serving after {broken} failed"
        ));
    }
    Ok(())
}

/// I1 fencing: v1's late failure leaves v2 serving and v2 answers.
pub fn check_late_v1_failure(obs: &LateFailure) -> Result<(), String> {
    if obs.v1_generation == obs.v2_generation {
        return Err("v1 and v2 are the same Generation; the fence is not exercised".into());
    }
    if obs.late_failure_applied {
        return Err("v1's late failure was applied over serving v2".into());
    }
    if !obs.v2_serving {
        return Err("v2 stopped serving after v1's late failure".into());
    }
    match &obs.answered_by {
        Ok(g) if *g == obs.v2_generation => Ok(()),
        Ok(g) => Err(format!("answered by {g}, not v2 {}", obs.v2_generation)),
        Err(e) => Err(format!("v2 did not answer after v1's late failure: {e}")),
    }
}

/// Runs one host fault against `suite` and judges it.
pub async fn run_host_fault<S: HostFaultSuite>(suite: &S, case: HostFaultCase) -> CellResult {
    let outcome = match case {
        HostFaultCase::DigestMismatch => suite
            .digest_mismatch()
            .await
            .and_then(|o| check_digest_mismatch(&o)),
        HostFaultCase::SignatureRefusal => suite
            .signature_refusal()
            .await
            .and_then(|o| check_signature_refusal(&o)),
        HostFaultCase::KillMidCall => suite
            .kill_mid_call()
            .await
            .and_then(|o| check_kill_mid_call(&o)),
        HostFaultCase::MultiContextIsolation => suite
            .multi_context_isolation()
            .await
            .and_then(|o| check_multi_context_isolation(&o)),
        HostFaultCase::LateV1FailureAfterV2Attach => suite
            .late_v1_failure_after_v2_attach()
            .await
            .and_then(|o| check_late_v1_failure(&o)),
    };
    CellResult::new(suite.surface(), Suite::HostFault(case), outcome)
}

/// Runs every host fault against `suite`.
pub async fn run_host_fault_suite<S: HostFaultSuite>(suite: &S) -> Vec<CellResult> {
    let mut cells = Vec::with_capacity(HostFaultCase::ALL.len());
    for case in HostFaultCase::ALL {
        cells.push(run_host_fault(suite, case).await);
    }
    cells
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(text: &str) -> StartRefusal {
        StartRefusal {
            variant: "v".into(),
            refusal: text.into(),
            elapsed: Duration::from_millis(5),
            spawned: false,
            restarts: 0,
        }
    }

    #[test]
    fn digest_mismatch_requires_reason_speed_and_nothing_spawned() {
        assert_eq!(
            check_digest_mismatch(&refusal("SW_EXTENSION_DIGEST: x")),
            Ok(())
        );
        assert!(check_digest_mismatch(&refusal("SW_EXTENSION_HELLO")).is_err());
        let mut slow = refusal("SW_EXTENSION_DIGEST");
        slow.elapsed = FAST_REFUSAL;
        assert!(check_digest_mismatch(&slow).is_err());
        let mut spawned = refusal("SW_EXTENSION_DIGEST");
        spawned.spawned = true;
        assert!(check_digest_mismatch(&spawned).is_err());
        let mut restarted = refusal("SW_EXTENSION_DIGEST");
        restarted.restarts = 1;
        assert!(check_digest_mismatch(&restarted).is_err());
    }

    #[test]
    fn signature_refusal_needs_both_variants() {
        let one = vec![refusal("SW_EXTENSION_SIGNATURE")];
        assert!(check_signature_refusal(&one).is_err());
        let two = vec![
            refusal("SW_EXTENSION_SIGNATURE"),
            refusal("SW_MODULE_UPGRADE_PROMOTION_REFUSED"),
        ];
        assert_eq!(check_signature_refusal(&two), Ok(()));
    }

    #[test]
    fn a_killed_call_that_answers_or_leaks_fails() {
        let good = KilledCall {
            error: Some("ended".into()),
            after_kill: Duration::from_millis(10),
            cleaned_up: true,
            permits_released: true,
        };
        assert_eq!(check_kill_mid_call(&good), Ok(()));
        assert!(
            check_kill_mid_call(&KilledCall {
                error: None,
                ..good.clone()
            })
            .is_err()
        );
        assert!(
            check_kill_mid_call(&KilledCall {
                permits_released: false,
                ..good.clone()
            })
            .is_err()
        );
        assert!(
            check_kill_mid_call(&KilledCall {
                cleaned_up: false,
                ..good
            })
            .is_err()
        );
    }

    #[test]
    fn isolation_refuses_a_leak_across_contexts() {
        let good = ContextIsolation {
            healthy: Ok("a".into()),
            broken: Err("SW_EXTENSION_DIGEST".into()),
            broken_elapsed: Duration::from_millis(1),
            healthy_saw_contexts: vec!["ctx-a".into()],
            contexts: ("ctx-a".into(), "ctx-b".into()),
            healthy_still_serving: true,
        };
        assert_eq!(check_multi_context_isolation(&good), Ok(()));
        let leaked = ContextIsolation {
            healthy_saw_contexts: vec!["ctx-a".into(), "ctx-b".into()],
            ..good
        };
        assert!(check_multi_context_isolation(&leaked).is_err());
    }

    #[test]
    fn a_late_failure_over_v2_fails() {
        let good = LateFailure {
            v1_generation: "g1".into(),
            v2_generation: "g2".into(),
            late_failure_applied: false,
            v2_serving: true,
            answered_by: Ok("g2".into()),
        };
        assert_eq!(check_late_v1_failure(&good), Ok(()));
        assert!(
            check_late_v1_failure(&LateFailure {
                late_failure_applied: true,
                ..good.clone()
            })
            .is_err()
        );
        assert!(
            check_late_v1_failure(&LateFailure {
                answered_by: Ok("g1".into()),
                ..good
            })
            .is_err()
        );
    }
}
