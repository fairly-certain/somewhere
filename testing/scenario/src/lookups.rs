//! A crash loop in a lookup (finding F41): `kill_during_lookup: {key, times}` kills the
//! daemon each time it hands the keyed Operation's lookup to a worker, before the provider
//! answers, for the next `times` lookups. The init system starts the daemon again before
//! anything else runs, as after the sweep's kill. A lookup writes no entry of its own, so no
//! journal boundary marks the kill: the world counts it.

use serde::Deserialize;
use sw_kernel::{EffectRequest, RequestKind};

use crate::world::{Down, World, WorldError};

/// `kill_during_lookup`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupKillSpec {
    pub key: String,
    pub times: u32,
}

/// A lookup kill armed for the keyed Operation: how many lookups it still kills, and how
/// many it killed.
#[derive(Debug, Clone)]
pub(crate) struct ArmedLookupKill {
    key: String,
    left: u32,
    pub(crate) fired: u32,
}

impl World {
    /// Arms `kill_during_lookup`.
    pub(crate) fn arm_lookup_kill(&mut self, spec: &LookupKillSpec) -> Result<(), WorldError> {
        self.armed().lookup_kills.push(ArmedLookupKill {
            key: spec.key.clone(),
            left: spec.times,
            fired: 0,
        });
        Ok(())
    }

    /// Kills daemon `index` when `request` is a lookup an armed kill names, and answers
    /// whether it did. The daemon is down until the world next runs.
    pub(crate) fn killed_at_lookup(&mut self, index: usize, request: &EffectRequest) -> bool {
        if request.kind != RequestKind::Reconcile {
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
            match armed
                .lookup_kills
                .iter_mut()
                .find(|k| k.key == key && k.left > 0)
            {
                Some(kill) => {
                    kill.left -= 1;
                    kill.fired += 1;
                    true
                }
                None => false,
            }
        };
        if fired {
            self.nodes[index].crash(Down::Supervised);
        }
        fired
    }

    /// How many lookups of the keyed Operation an armed kill killed.
    pub fn lookups_killed(&self, key: &str) -> u32 {
        self.armed()
            .lookup_kills
            .iter()
            .filter(|k| k.key == key)
            .map(|k| k.fired)
            .sum()
    }
}
