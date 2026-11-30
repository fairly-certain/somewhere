//! Time the host was awake (finding F50). The kernel takes time from the clock it is handed,
//! and a sleep shows only as the wall clock running ahead. The driver compares the wall
//! clock with the monotonic clock, which stops while the host sleeps, and reports each gap
//! it finds with [`crate::Kernel::clock_moved`]. The kernel keeps the gaps of this epoch in
//! memory, each at the log position it was reported at, so a rule can tell which gaps fell
//! after an entry.

use jiff::{SignedDuration, Timestamp};

use crate::cursor::Seq;

/// How the wall clock moved apart from the host's awake time across one read of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockGap {
    /// The wall clock ran this far ahead of the awake time: the host slept, or its clock was
    /// set forward.
    Slept(SignedDuration),
    /// The wall clock went back this far: it was set back.
    WoundBack(SignedDuration),
}

/// One recorded clock gap paired with the wall-clock instant it was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordedClockGap {
    pub at: Timestamp,
    pub gap: ClockGap,
}

/// The gaps reported in this epoch, in the order they were reported, each with the newest
/// log position when it was. Memory only: a restart forgets them, which never lengthens
/// anything.
#[derive(Debug, Clone, Default)]
pub struct Gaps(Vec<(Seq, Option<Timestamp>, ClockGap)>);

impl Gaps {
    /// Records `gap`, reported when the log's newest position was `at`.
    pub fn record(&mut self, at: Seq, gap: ClockGap) {
        self.0.push((at, None, gap));
    }

    /// Records `gap`, observed at wall-clock instant `observed_at` when the log's newest
    /// position was `at`.
    pub fn record_at(&mut self, at: Seq, observed_at: Timestamp, gap: ClockGap) {
        self.0.push((at, Some(observed_at), gap));
    }

    /// The most recently reported clock gap in this epoch, if any.
    pub fn last(&self) -> Option<ClockGap> {
        self.0.last().map(|(_, _, gap)| *gap)
    }

    /// The most recently reported timestamped clock gap in this epoch, if any.
    pub fn last_recorded(&self) -> Option<RecordedClockGap> {
        self.0.iter().rev().find_map(|(_, observed_at, gap)| {
            observed_at.map(|at| RecordedClockGap { at, gap: *gap })
        })
    }

    /// Every timestamped clock gap observed at or after `since`, in the order reported.
    pub fn since_time(&self, since: Timestamp) -> Vec<RecordedClockGap> {
        self.0
            .iter()
            .filter_map(|(_, observed_at, gap)| {
                let at = (*observed_at)?;
                (at >= since).then_some(RecordedClockGap { at, gap: *gap })
            })
            .collect()
    }

    /// How far the wall clock moved apart from awake time after position `since`: the time
    /// slept less the time the clock was set back.
    pub fn since(&self, since: Seq) -> SignedDuration {
        self.0.iter().filter(|(at, _, _)| *at >= since).fold(
            SignedDuration::ZERO,
            |moved, (_, _, gap)| match gap {
                ClockGap::Slept(span) => moved.saturating_add(*span),
                ClockGap::WoundBack(span) => moved.saturating_sub(*span),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_gaps_after_the_position_count_and_a_clock_set_back_subtracts() {
        let mut gaps = Gaps::default();
        gaps.record(Seq::new(3), ClockGap::Slept(SignedDuration::from_hours(1)));
        gaps.record(Seq::new(7), ClockGap::Slept(SignedDuration::from_mins(30)));
        gaps.record(
            Seq::new(9),
            ClockGap::WoundBack(SignedDuration::from_mins(10)),
        );
        assert_eq!(gaps.since(Seq::new(5)), SignedDuration::from_mins(20));
        assert_eq!(gaps.since(Seq::new(1)), SignedDuration::from_mins(80));
        assert_eq!(gaps.since(Seq::new(10)), SignedDuration::ZERO);
        assert_eq!(
            gaps.last(),
            Some(ClockGap::WoundBack(SignedDuration::from_mins(10)))
        );
    }

    #[test]
    fn timestamped_gaps_filter_by_wall_clock_instant() {
        let mut gaps = Gaps::default();
        let t1: Timestamp = "2026-11-26T10:00:00Z".parse().unwrap();
        let t2: Timestamp = "2026-11-26T11:00:00Z".parse().unwrap();
        let t3: Timestamp = "2026-11-26T12:00:00Z".parse().unwrap();
        gaps.record_at(
            Seq::new(1),
            t1,
            ClockGap::Slept(SignedDuration::from_secs(45)),
        );
        gaps.record_at(
            Seq::new(2),
            t3,
            ClockGap::Slept(SignedDuration::from_secs(90)),
        );
        assert_eq!(
            gaps.last_recorded(),
            Some(RecordedClockGap {
                at: t3,
                gap: ClockGap::Slept(SignedDuration::from_secs(90)),
            })
        );
        assert_eq!(
            gaps.since_time(t2),
            vec![RecordedClockGap {
                at: t3,
                gap: ClockGap::Slept(SignedDuration::from_secs(90)),
            }]
        );
    }
}
