//! Threshold ratcheting: tightens limits to better measured values without ever loosening.

use crate::check::judge;
use crate::record::{Better, Change, Line};
use crate::thresholds::{Thresholds, worse_by};

/// Tightens each threshold whose judged line beats it by more than its noise band.
///
/// The new limit keeps the noise band's margin above (or below, for [`Better::Higher`]) the
/// measured value, rounded to three significant digits, and never tighter than the floor.
/// RAM-disk latencies move no limit. Host-specific limits keep their reason and finding.
pub fn ratchet(th: &Thresholds, lines: &[Line], host: &str) -> (Thresholds, Vec<Change>) {
    let mut out = th.clone();
    let mut changes = Vec::new();
    for j in judge(th, lines) {
        let line = j.line;
        let key = line.key();
        let Some(shared_orig) = th.get(&key) else {
            continue;
        };
        if line.on_ram_disk() {
            continue;
        }
        let (effective, own_host) = shared_orig.for_host(&line.host_of(host));
        if worse_by(&effective, line.value) >= -effective.noise {
            continue;
        }
        let raw_limit = match effective.better {
            Better::Lower => line.value * (1.0 + effective.noise),
            Better::Higher => line.value * (1.0 - effective.noise),
        };
        let mut limit = round_significant(raw_limit, 3);
        if effective.floor != 0.0
            && worse_by(&effective, effective.floor) > worse_by(&effective, limit)
        {
            limit = effective.floor;
        }
        if worse_by(&effective, limit) >= 0.0 {
            continue;
        }
        if let Some(shared) = out.get_mut(&key) {
            if own_host.is_empty() {
                changes.push(Change {
                    key: key.clone(),
                    host: String::new(),
                    from: effective.limit,
                    to: limit,
                });
                shared.limit = limit;
                shared.reason.clear();
            } else {
                changes.push(Change {
                    key: key.clone(),
                    host: own_host.clone(),
                    from: effective.limit,
                    to: limit,
                });
                if let Some(moved) = shared.hosts.get_mut(&own_host) {
                    moved.limit = limit;
                }
            }
        }
    }
    (out, changes)
}

/// Rounds `v` to `digits` significant figures.
fn round_significant(v: f64, digits: i32) -> f64 {
    if v == 0.0 {
        return 0.0;
    }
    let scale = 10_f64.powf(f64::from(digits) - v.abs().log10().ceil());
    (v * scale).round() / scale
}
