//! The pack-behaviour suite of the bundle conformance matrix ([`crate::bundle_matrix`]): what an
//! external Bundle Protocol 2 pack does on its own pipe, judged by invariant I2 of
//! bundle-role-call-resilience-plan.md and the host's cleared-environment contract.
//!
//! The suite holds no daemon-internal type. A [`PackBehaviourSuite`] is any runner that can
//! start a pack cold, call its surface under a budget, drop callers and read the
//! environment the pack ran with. Somewhere's tests implement it over the module host's own
//! start; `sw bundle conform` (Bundle Plane v2) implements it over an installed pack, and the
//! same checks judge both.

use std::future::Future;
use std::time::Duration;

use crate::bundle_matrix::{BundleSurface, CellResult, PackBehaviourCase, Suite};

/// How many cold callers the wake case sends at once.
pub const COLD_CALLERS: usize = 8;
/// How long a pack's slow call takes in the within-budget half of the slow-call case.
pub const SLOW_CALL: Duration = Duration::from_millis(150);
/// The budget the slow call must answer within.
pub const WITHIN_BUDGET: Duration = Duration::from_secs(2);
/// The budget a call that never answers must fail within, plus [`BUDGET_SLACK`].
pub const PAST_BUDGET: Duration = Duration::from_millis(400);
/// How far past its budget a call may end.
pub const BUDGET_SLACK: Duration = Duration::from_millis(600);

/// Fragments of an environment variable's name that mark it as an ambient secret or a
/// credential channel the host must never pass a pack.
pub const SECRET_MARKERS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "API_KEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "SSH_AUTH_SOCK",
    "GPG_AGENT",
    "AWS_",
    "GOOGLE_APPLICATION",
    "AZURE_",
    "GITHUB_",
    "GITLAB_",
    "OP_SESSION",
    "VAULT_",
    "NPM_CONFIG__AUTH",
];

/// What many concurrent cold callers saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdWake {
    pub callers: usize,
    /// How many callers got the pack's answer.
    pub answered: usize,
    /// How many times the pack was started for them.
    pub starts: usize,
    /// Each caller's error, if any.
    pub errors: Vec<String>,
}

/// What a call within its budget and one past it saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlowCalls {
    pub within: Result<String, String>,
    pub within_elapsed: Duration,
    pub past: Result<String, String>,
    pub past_elapsed: Duration,
}

/// What dropping in-flight callers left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedCallers {
    pub dropped: usize,
    /// Whether every call place was free again after the callers left.
    pub permits_released: bool,
    /// Callers still waiting for a process or a place after they left.
    pub waiting_after: usize,
    /// A call made after the callers left: its answer or error.
    pub follow_up: Result<String, String>,
}

/// The environment a pack ran with, and whether it served under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbientEnvironment {
    /// The names of every environment variable the pack's process saw.
    pub keys: Vec<String>,
    pub answered: Result<String, String>,
}

/// A runner that exercises one surface of an external pack through its pipe.
pub trait PackBehaviourSuite: Sync {
    fn surface(&self) -> BundleSurface;
    /// Sends `callers` concurrent calls to an idle (not started) pack.
    fn cold_start_wake(
        &self,
        callers: usize,
    ) -> impl Future<Output = Result<ColdWake, String>> + Send;
    /// One call the pack answers after `slow` under `within`, and one it never answers under
    /// `past`.
    fn slow_calls(
        &self,
        slow: Duration,
        within: Duration,
        past: Duration,
    ) -> impl Future<Output = Result<SlowCalls, String>> + Send;
    /// Fills every call place with calls the pack holds, drops them all, then calls again.
    fn drop_callers(&self) -> impl Future<Output = Result<DroppedCallers, String>> + Send;
    fn ambient_environment(
        &self,
    ) -> impl Future<Output = Result<AmbientEnvironment, String>> + Send;
}

/// Every cold caller answered by exactly one start.
pub fn check_cold_start_wake(obs: &ColdWake) -> Result<(), String> {
    if obs.answered != obs.callers {
        return Err(format!(
            "{} of {} cold callers answered: {:?}",
            obs.answered, obs.callers, obs.errors
        ));
    }
    if obs.starts != 1 {
        return Err(format!("{} starts for one cold wake, not 1", obs.starts));
    }
    Ok(())
}

/// The call within budget answers; the one past it fails, in time.
pub fn check_slow_calls(obs: &SlowCalls) -> Result<(), String> {
    if let Err(e) = &obs.within {
        return Err(format!(
            "the call within budget failed after {:?}: {e}",
            obs.within_elapsed
        ));
    }
    if obs.within_elapsed >= WITHIN_BUDGET {
        return Err(format!(
            "the call within budget took {:?}",
            obs.within_elapsed
        ));
    }
    if let Ok(a) = &obs.past {
        return Err(format!("the call past its budget answered: {a}"));
    }
    if obs.past_elapsed >= PAST_BUDGET + BUDGET_SLACK {
        return Err(format!(
            "the call past its {PAST_BUDGET:?} budget took {:?} to fail",
            obs.past_elapsed
        ));
    }
    Ok(())
}

/// Every dropped caller released its place and stopped waiting; the next call answers.
pub fn check_dropped_callers(obs: &DroppedCallers) -> Result<(), String> {
    if obs.dropped == 0 {
        return Err("no caller was dropped".into());
    }
    if !obs.permits_released {
        return Err(format!(
            "{} dropped callers left a call place held",
            obs.dropped
        ));
    }
    if obs.waiting_after != 0 {
        return Err(format!(
            "{} callers still wait after leaving",
            obs.waiting_after
        ));
    }
    obs.follow_up
        .as_ref()
        .map(|_| ())
        .map_err(|e| format!("the call after the dropped callers failed: {e}"))
}

/// The pack answered with no ambient secret or credential channel in its environment.
pub fn check_ambient_environment(obs: &AmbientEnvironment) -> Result<(), String> {
    let leaked: Vec<&String> = obs
        .keys
        .iter()
        .filter(|k| {
            let upper = k.to_ascii_uppercase();
            SECRET_MARKERS.iter().any(|m| upper.contains(m))
        })
        .collect();
    if !leaked.is_empty() {
        return Err(format!("ambient secrets reached the pack: {leaked:?}"));
    }
    obs.answered
        .as_ref()
        .map(|_| ())
        .map_err(|e| format!("the pack did not answer under the scrubbed environment: {e}"))
}

/// Runs one pack behaviour against `suite` and judges it.
pub async fn run_pack_behaviour<S: PackBehaviourSuite>(
    suite: &S,
    case: PackBehaviourCase,
) -> CellResult {
    let outcome = match case {
        PackBehaviourCase::ColdStartWake => suite
            .cold_start_wake(COLD_CALLERS)
            .await
            .and_then(|o| check_cold_start_wake(&o)),
        PackBehaviourCase::SlowCallWithinBudget => suite
            .slow_calls(SLOW_CALL, WITHIN_BUDGET, PAST_BUDGET)
            .await
            .and_then(|o| check_slow_calls(&o)),
        PackBehaviourCase::CancelOnDropAndPermitRelease => suite
            .drop_callers()
            .await
            .and_then(|o| check_dropped_callers(&o)),
        PackBehaviourCase::ZeroAmbientSecretDependence => suite
            .ambient_environment()
            .await
            .and_then(|o| check_ambient_environment(&o)),
    };
    CellResult::new(suite.surface(), Suite::PackBehaviour(case), outcome)
}

/// Runs every pack behaviour against `suite`.
pub async fn run_pack_behaviour_suite<S: PackBehaviourSuite>(suite: &S) -> Vec<CellResult> {
    let mut cells = Vec::with_capacity(PackBehaviourCase::ALL.len());
    for case in PackBehaviourCase::ALL {
        cells.push(run_pack_behaviour(suite, case).await);
    }
    cells
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cold_wake_needs_every_answer_and_one_start() {
        let good = ColdWake {
            callers: 8,
            answered: 8,
            starts: 1,
            errors: vec![],
        };
        assert_eq!(check_cold_start_wake(&good), Ok(()));
        assert!(
            check_cold_start_wake(&ColdWake {
                starts: 2,
                ..good.clone()
            })
            .is_err()
        );
        assert!(
            check_cold_start_wake(&ColdWake {
                answered: 7,
                ..good
            })
            .is_err()
        );
    }

    #[test]
    fn slow_calls_hold_one_attempt_clock() {
        let good = SlowCalls {
            within: Ok("a".into()),
            within_elapsed: SLOW_CALL,
            past: Err("timeout".into()),
            past_elapsed: PAST_BUDGET,
        };
        assert_eq!(check_slow_calls(&good), Ok(()));
        assert!(
            check_slow_calls(&SlowCalls {
                past: Ok("late".into()),
                ..good.clone()
            })
            .is_err()
        );
        assert!(
            check_slow_calls(&SlowCalls {
                past_elapsed: PAST_BUDGET + BUDGET_SLACK,
                ..good
            })
            .is_err()
        );
    }

    #[test]
    fn dropped_callers_must_release_and_follow_up_must_answer() {
        let good = DroppedCallers {
            dropped: 2,
            permits_released: true,
            waiting_after: 0,
            follow_up: Ok("a".into()),
        };
        assert_eq!(check_dropped_callers(&good), Ok(()));
        assert!(
            check_dropped_callers(&DroppedCallers {
                permits_released: false,
                ..good.clone()
            })
            .is_err()
        );
        assert!(
            check_dropped_callers(&DroppedCallers {
                follow_up: Err("busy".into()),
                ..good
            })
            .is_err()
        );
    }

    #[test]
    fn an_ambient_secret_in_the_pack_environment_fails() {
        let good = AmbientEnvironment {
            keys: vec!["PATH".into(), "LANG".into()],
            answered: Ok("a".into()),
        };
        assert_eq!(check_ambient_environment(&good), Ok(()));
        for leaked in ["GITHUB_TOKEN", "SSH_AUTH_SOCK", "aws_secret_access_key"] {
            let bad = AmbientEnvironment {
                keys: vec!["PATH".into(), leaked.into()],
                answered: Ok("a".into()),
            };
            assert!(check_ambient_environment(&bad).is_err(), "{leaked}");
        }
    }
}
