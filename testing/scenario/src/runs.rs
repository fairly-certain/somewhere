//! A crash loop in a write's run that reaches the restart limit with the last run done
//! (S20). `kill_runs: {key, lost, landed}` kills the daemon at the keyed
//! Operation's runs. The next `lost` runs die after their `effect_begun` commits and before
//! they reach the provider, so nothing happens and a lookup finds them absent. The `landed`
//! runs after those die once the provider performed them and before the daemon records the
//! answer. The init system starts the daemon again before anything else runs, as after the
//! sweep's kill. Every kill is one the file plans, so it stays a process kill.

use serde::Deserialize;
use sw_kernel::{EffectRequest, RequestKind};

use crate::world::{Down, World, WorldError};

/// `kill_runs`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunKillSpec {
    pub key: String,
    pub lost: u32,
    pub landed: u32,
}

/// Where a run kill falls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunKill {
    /// Before the request reaches the provider.
    BeforeDispatch,
    /// After the provider performed it, before the daemon records its answer.
    AfterLanding,
}

/// A run kill armed for the keyed Operation: how many runs it still kills at each point.
#[derive(Debug, Clone)]
pub(crate) struct ArmedRunKill {
    key: String,
    lost: u32,
    landed: u32,
}

impl World {
    /// Arms `kill_runs`.
    pub(crate) fn arm_run_kill(&mut self, spec: &RunKillSpec) -> Result<(), WorldError> {
        self.armed().run_kills.push(ArmedRunKill {
            key: spec.key.clone(),
            lost: spec.lost,
            landed: spec.landed,
        });
        Ok(())
    }

    /// Kills daemon `index` when `request` is a run an armed kill names at `at`, and answers
    /// whether it did. A run is killed after landing only once every kill before dispatch
    /// is spent.
    pub(crate) fn killed_at_run(
        &mut self,
        index: usize,
        request: &EffectRequest,
        at: RunKill,
    ) -> bool {
        if request.kind != RequestKind::Run {
            return false;
        }
        let Some(key) = self.nodes[index]
            .kernel
            .as_ref()
            .and_then(|k| k.operation(request.attempt.operation))
            .map(|r| r.key.as_str().to_owned())
        else {
            return false;
        };
        let fired = {
            let mut armed = self.armed();
            match armed.run_kills.iter_mut().find(|k| k.key == key) {
                Some(kill) if at == RunKill::BeforeDispatch && kill.lost > 0 => {
                    kill.lost -= 1;
                    true
                }
                Some(kill) if at == RunKill::AfterLanding && kill.lost == 0 && kill.landed > 0 => {
                    kill.landed -= 1;
                    true
                }
                _ => false,
            }
        };
        if fired {
            self.nodes[index].crash(Down::Supervised);
        }
        fired
    }
}
