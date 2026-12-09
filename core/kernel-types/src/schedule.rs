//! Recurring read declaration and recorded schedule types (capabilities.md,
//! "Observations and notifications"; fixtures decision 26).

use std::fmt;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::bucket::{BucketKey, Rate};
use crate::state::{EffectClass, Retention, TerminalKind};

/// The source instance a recurring read is charged to, from its arguments, or why they
/// name none.
pub type SourceOf = Arc<dyn Fn(&Value) -> Result<String, SourceRefused> + Send + Sync>;

/// Why a recurring read's arguments name no source it can be charged to: the reason and
/// message its admission is refused with, before an Operation exists. A family names its
/// own reason, such as an unknown instance, so the refusal carries that reason's next
/// action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRefused {
    pub reason: crate::reason::Reason,
    pub message: String,
}

impl SourceRefused {
    pub fn new(reason: crate::reason::Reason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }

    /// Arguments that name no source, `why`: `SW_ARGUMENTS_INVALID`.
    pub fn arguments(why: impl std::fmt::Display) -> Self {
        Self::new(
            crate::reason::SW_ARGUMENTS_INVALID,
            format!("the arguments name no source for the schedule: {why}"),
        )
    }
}

/// Whether a succeeded read's output holds, such as a readiness step that is true.
pub type Holds = Arc<dyn Fn(&Map<String, Value>) -> bool + Send + Sync>;

/// A source budget: the bucket every recurring Operation on one source shares.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SourceBudget {
    pub capacity: u32,
    pub refill: Rate,
}

/// A shorter interval while the last read does not hold. A read that failed never holds;
/// a succeeded read holds unless `holds` says it does not.
#[derive(Clone)]
pub struct WhileFailing {
    pub interval: SignedDuration,
    pub holds: Option<Holds>,
}

impl fmt::Debug for WhileFailing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WhileFailing")
            .field("interval", &self.interval)
            .field("holds", &self.holds.is_some())
            .finish()
    }
}

/// A recurring capability's schedule: a read every `interval` plus up to `jitter`, drawn
/// from the kernel's seeded random source, each charged one token of `source`'s budget.
#[derive(Clone)]
pub struct Recurrence {
    pub interval: SignedDuration,
    pub jitter: SignedDuration,
    pub while_failing: Option<WhileFailing>,
    pub source: SourceOf,
    pub budget: SourceBudget,
}

impl fmt::Debug for Recurrence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recurrence")
            .field("interval", &self.interval)
            .field("jitter", &self.jitter)
            .field("while_failing", &self.while_failing)
            .field("budget", &self.budget)
            .finish_non_exhaustive()
    }
}

/// Why a schedule is refused at registration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScheduleError {
    #[error("only a repeatable read recurs, not a {0}")]
    NotARead(&'static str),
    #[error("a recurring read keeps latest_only")]
    Retention,
    #[error("the interval and jitter are whole seconds, the interval at least one")]
    Interval,
    #[error(
        "the interval while failing is whole seconds, at least one and shorter than the interval"
    )]
    WhileFailing,
    #[error("the source budget cannot pay for a read: it holds no token or never refills")]
    Budget,
    #[error("latest_only retention needs a schedule")]
    RetentionWithoutSchedule,
    #[error("a trigger by a settled capability needs a schedule")]
    TriggerWithoutSchedule,
}

fn whole_seconds(d: SignedDuration) -> Option<u32> {
    (d.subsec_nanos() == 0 && d.as_secs() >= 0)
        .then(|| u32::try_from(d.as_secs()).ok())
        .flatten()
}

impl Recurrence {
    /// Checks what types cannot: whole seconds, a shorter interval while failing, a budget
    /// that pays for a read, a repeatable read keeping `latest_only`.
    pub fn check(&self, class: EffectClass, retention: Retention) -> Result<(), ScheduleError> {
        if class != EffectClass::RepeatableRead {
            return Err(ScheduleError::NotARead(class.as_str()));
        }
        if retention != Retention::LatestOnly {
            return Err(ScheduleError::Retention);
        }
        self.recorded_check()
    }

    /// The checks every schedule passes, the kernel's own included.
    pub fn recorded_check(&self) -> Result<(), ScheduleError> {
        let interval = whole_seconds(self.interval).filter(|s| *s >= 1);
        if interval.is_none() || whole_seconds(self.jitter).is_none() {
            return Err(ScheduleError::Interval);
        }
        if let Some(failing) = &self.while_failing
            && (whole_seconds(failing.interval).is_none_or(|s| s < 1)
                || failing.interval >= self.interval)
        {
            return Err(ScheduleError::WhileFailing);
        }
        if self.budget.capacity < 1 || self.budget.refill.tokens_per_hour <= 0.0 {
            return Err(ScheduleError::Budget);
        }
        Ok(())
    }

    /// The schedule an Intent's entry records for `arguments` in the default Context.
    pub fn recorded(&self, arguments: &Value) -> Result<Schedule, SourceRefused> {
        self.recorded_in(arguments, &crate::context::ContextId::default())
    }

    /// The schedule an Intent's entry records for `arguments` in `context`.
    /// Non-default Contexts receive an isolated `source:<name>@ctx:<context>` bucket key so
    /// one tenant's recurring schedule cannot starve another tenant's token bucket (P4).
    pub fn recorded_in(
        &self,
        arguments: &Value,
        context: &crate::context::ContextId,
    ) -> Result<Schedule, SourceRefused> {
        let source = (self.source)(arguments)?;
        let budget = if context.is_default() {
            BucketKey::new(format!("source:{source}"))
        } else {
            BucketKey::new(format!("source:{source}@ctx:{context}"))
        };
        Ok(Schedule {
            interval_seconds: whole_seconds(self.interval).unwrap_or(1),
            jitter_seconds: whole_seconds(self.jitter).unwrap_or(0),
            while_failing_seconds: self
                .while_failing
                .as_ref()
                .and_then(|f| whole_seconds(f.interval)),
            budget,
        })
    }

    /// Whether a read that ended `state` with `output` holds.
    pub fn holds(&self, state: TerminalKind, output: &Map<String, Value>) -> bool {
        state == TerminalKind::Succeeded
            && self
                .while_failing
                .as_ref()
                .and_then(|f| f.holds.as_ref())
                .is_none_or(|holds| holds(output))
    }
}

/// The schedule an Intent's entry records: whole seconds and the source budget's key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub interval_seconds: u32,
    pub jitter_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub while_failing_seconds: Option<u32>,
    pub budget: BucketKey,
}

/// Why a recurring Operation reads next when it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadCause {
    /// Its interval with jitter after the last read.
    Scheduled,
    /// Its shorter interval, since the last read does not hold.
    WhileFailing,
    /// The source budget was empty when the read was due: it reads once the bucket holds a
    /// token again.
    BudgetEmpty,
}

impl ReadCause {
    /// The purpose its time subject names.
    pub fn purpose(self) -> &'static str {
        match self {
            ReadCause::Scheduled => "next scheduled read",
            ReadCause::WhileFailing => "next read while the last does not hold",
            ReadCause::BudgetEmpty => "next read once the source budget holds a token",
        }
    }
}

/// Optional integer member in a recurring read's output overriding the next wait interval
/// in seconds (clamped to [`MIN_ADAPTIVE_INTERVAL_SECS`]..=[`MAX_ADAPTIVE_INTERVAL_SECS`]).
pub const NEXT_INTERVAL_SECS_KEY: &str = "_next_interval_secs";

/// Optional integer member in a recurring read's output overriding the random jitter window
/// (in seconds) paired with [`NEXT_INTERVAL_SECS_KEY`].
pub const NEXT_JITTER_SECS_KEY: &str = "_next_jitter_secs";

/// Optional boolean member in a recurring read's output marking the canonical observation
/// unchanged from the prior published read (or 304 Not Modified), enabling zero-churn skip.
pub const UNCHANGED_KEY: &str = "_unchanged";

/// Minimum adaptive recurring-read delay (1 second).
pub const MIN_ADAPTIVE_INTERVAL_SECS: u32 = 1;

/// Maximum adaptive recurring-read delay (3600 seconds / 1 hour).
pub const MAX_ADAPTIVE_INTERVAL_SECS: u32 = 3600;

/// Adaptive next-wait override extracted from a recurring read's output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveDelay {
    pub interval_seconds: u32,
    pub jitter_seconds: Option<u32>,
}

impl AdaptiveDelay {
    /// Builds a clamped adaptive delay with optional jitter override.
    pub fn new(interval_seconds: u32, jitter_seconds: Option<u32>) -> Self {
        let interval =
            interval_seconds.clamp(MIN_ADAPTIVE_INTERVAL_SECS, MAX_ADAPTIVE_INTERVAL_SECS);
        let jitter = jitter_seconds.map(|j| j.min(interval));
        Self {
            interval_seconds: interval,
            jitter_seconds: jitter,
        }
    }

    /// Extracts an adaptive delay override from a recurring read's output map, if present.
    pub fn from_output(output: &Map<String, Value>) -> Option<Self> {
        let raw = output.get(NEXT_INTERVAL_SECS_KEY)?.as_u64()?;
        let clamped = raw.clamp(
            u64::from(MIN_ADAPTIVE_INTERVAL_SECS),
            u64::from(MAX_ADAPTIVE_INTERVAL_SECS),
        );
        let interval = u32::try_from(clamped).ok()?;
        let jitter = output
            .get(NEXT_JITTER_SECS_KEY)
            .and_then(Value::as_u64)
            .and_then(|j| u32::try_from(j.min(u64::from(interval))).ok());
        Some(Self {
            interval_seconds: interval,
            jitter_seconds: jitter,
        })
    }

    /// Writes this adaptive delay onto a recurring read's output map.
    pub fn write_to(&self, output: &mut Map<String, Value>) {
        output.insert(
            NEXT_INTERVAL_SECS_KEY.into(),
            Value::from(self.interval_seconds),
        );
        if let Some(jitter) = self.jitter_seconds {
            output.insert(NEXT_JITTER_SECS_KEY.into(), Value::from(jitter));
        }
    }
}

/// Whether a recurring read's output marks the observation unchanged from the prior
/// published read (zero-churn skip).
pub fn is_unchanged(output: &Map<String, Value>) -> bool {
    output
        .get(UNCHANGED_KEY)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_delay_clamps_bounds_and_round_trips_through_output() {
        let mut out = Map::new();
        out.insert(NEXT_INTERVAL_SECS_KEY.into(), Value::from(0_u64));
        assert_eq!(
            AdaptiveDelay::from_output(&out),
            Some(AdaptiveDelay {
                interval_seconds: MIN_ADAPTIVE_INTERVAL_SECS,
                jitter_seconds: None,
            })
        );

        out.insert(NEXT_INTERVAL_SECS_KEY.into(), Value::from(99_999_u64));
        out.insert(NEXT_JITTER_SECS_KEY.into(), Value::from(5_000_u64));
        assert_eq!(
            AdaptiveDelay::from_output(&out),
            Some(AdaptiveDelay {
                interval_seconds: MAX_ADAPTIVE_INTERVAL_SECS,
                jitter_seconds: Some(MAX_ADAPTIVE_INTERVAL_SECS),
            })
        );

        let mut written = Map::new();
        AdaptiveDelay::new(90, Some(15)).write_to(&mut written);
        assert_eq!(
            AdaptiveDelay::from_output(&written),
            Some(AdaptiveDelay {
                interval_seconds: 90,
                jitter_seconds: Some(15),
            })
        );
        assert!(!is_unchanged(&written));
        written.insert(UNCHANGED_KEY.into(), Value::Bool(true));
        assert!(is_unchanged(&written));
    }
}
