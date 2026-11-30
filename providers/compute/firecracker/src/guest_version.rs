//! Tracks per-machine `guest_version` values observed from `sw-machined`
//! `/v1/observations` responses without changing `sw_compute::Resource`.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};

use crate::wire::Observation;

/// Captures observed `guest_version` per active machine during `Observations` reads.
/// When `full_sweep` is true, entries for machines absent or retired/destroyed are cleared.
pub(crate) fn record(
    cache: &Mutex<HashMap<String, String>>,
    machines: &[Observation],
    full_sweep: bool,
) {
    let mut versions = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if full_sweep {
        versions.clear();
    }
    let mut seen_active = BTreeSet::new();
    for obs in machines {
        if obs.retirement.is_some() || obs.state == "destroyed" {
            continue;
        }
        let name = &obs.machine.spec.name;
        if !seen_active.insert(name.as_str()) {
            continue;
        }
        match obs.guest_version.as_deref().filter(|v| !v.is_empty()) {
            Some(version) => {
                versions.insert(name.clone(), version.to_owned());
            }
            None => {
                versions.remove(name);
            }
        }
    }
}

/// Returns the last observed `guest_version` for `name`, if any.
pub(crate) fn get(cache: &Mutex<HashMap<String, String>>, name: &str) -> Option<String> {
    cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(name)
        .cloned()
}
