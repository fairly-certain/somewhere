//! How long the driver's steps take (rust-r2.md, "The P7 path and the scorecard": the step
//! loop's `kernel.step.p99`, finding F5). The driver records each `Kernel::step` it runs, and
//! the percentiles are read over the newest [`StepTimes::WINDOW`] steps when the daemon View
//! or a measurement asks, so a step costs one push and never a sort.

use std::collections::VecDeque;

/// How long the driver's steps take, over its newest steps.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Steps {
    pub count: u64,
    pub last_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

/// The newest steps' durations in milliseconds, and how many steps ran in all.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StepTimes {
    newest: VecDeque<f64>,
    count: u64,
}

impl StepTimes {
    /// How many of the newest steps the percentiles are over, as the contract's
    /// `DaemonLoad.steps` states.
    pub const WINDOW: usize = 4096;

    /// Records one step that took `ms`.
    pub fn record(&mut self, ms: f64) {
        if self.newest.len() == Self::WINDOW {
            self.newest.pop_front();
        }
        self.newest.push_back(ms);
        self.count += 1;
    }

    /// The steps so far, with the percentiles over the newest.
    pub fn steps(&self) -> Steps {
        let mut sorted: Vec<f64> = self.newest.iter().copied().collect();
        sorted.sort_by(f64::total_cmp);
        let last = self.newest.back().copied().unwrap_or_default();
        Steps {
            count: self.count,
            last_ms: last,
            p95_ms: percentile(&sorted, 95).unwrap_or(last),
            p99_ms: percentile(&sorted, 99).unwrap_or(last),
        }
    }
}

/// The `p`th percentile of `sorted`, nearest rank.
fn percentile(sorted: &[f64], p: usize) -> Option<f64> {
    let at = (sorted.len() * p).div_ceil(100).checked_sub(1)?;
    sorted.get(at).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_percentiles_are_over_the_newest_steps_by_nearest_rank() {
        let mut times = StepTimes::default();
        assert_eq!(times.steps(), Steps::default());
        for ms in 1..=100 {
            times.record(f64::from(ms));
        }
        let steps = times.steps();
        assert_eq!(steps.count, 100);
        assert_eq!(steps.last_ms, 100.0);
        assert_eq!(steps.p95_ms, 95.0);
        assert_eq!(steps.p99_ms, 99.0);
        for _ in 0..StepTimes::WINDOW {
            times.record(1.0);
        }
        let steps = times.steps();
        assert_eq!(steps.count, 100 + StepTimes::WINDOW as u64);
        assert_eq!(steps.p99_ms, 1.0, "older steps leave the window");
    }
}
