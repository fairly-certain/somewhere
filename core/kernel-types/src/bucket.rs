//! Token bucket types (kernel.md, "One mechanism per noun").

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::error::{Code, Refusal};
use crate::reason;

/// A bucket's key: `source:<instance>`, `principal:<principal>`, `stream:<id>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BucketKey(String);

impl BucketKey {
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BucketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// How fast a bucket refills.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Rate {
    pub tokens_per_hour: f64,
}

/// One bucket as its row stores it. Reading it at an instant refills it for the time
/// since `at`, capped at `capacity`; a clock that went back refills nothing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bucket {
    pub capacity: u32,
    pub refill: Rate,
    pub tokens: f64,
    pub at: Timestamp,
}

/// A charge the bucket cannot pay. Nothing ran.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("budget {key} has {tokens:.2} of {capacity} tokens; {needed} needed")]
pub struct Exhausted {
    pub key: BucketKey,
    pub tokens: f64,
    pub capacity: u32,
    pub needed: u32,
}

impl From<Exhausted> for Refusal {
    fn from(e: Exhausted) -> Refusal {
        Refusal::new(
            Code::BudgetExceeded,
            reason::SW_BUDGET_EXHAUSTED,
            e.to_string(),
        )
        .retryable()
    }
}

impl Bucket {
    /// A full bucket at `now`.
    pub fn full(capacity: u32, refill: Rate, now: Timestamp) -> Self {
        Self {
            capacity,
            refill,
            tokens: f64::from(capacity),
            at: now,
        }
    }

    /// The bucket as it reads at `now`.
    pub fn at(&self, now: Timestamp) -> Bucket {
        let mut bucket = self.clone();
        if now > self.at {
            let hours = now.duration_since(self.at).as_secs_f64() / 3600.0;
            bucket.tokens =
                (self.tokens + hours * self.refill.tokens_per_hour).min(f64::from(self.capacity));
            bucket.at = now;
        }
        bucket
    }

    /// Charges `n` tokens at `now`. An empty bucket refuses and is only refilled.
    pub fn take(&mut self, now: Timestamp, n: u32) -> Result<(), f64> {
        *self = self.at(now);
        if self.tokens < f64::from(n) {
            return Err(self.tokens);
        }
        self.tokens -= f64::from(n);
        Ok(())
    }

    /// Returns `n` tokens at `now`, capped at capacity: a stream budget is credited when
    /// what it charged is acknowledged.
    pub fn credit(&mut self, now: Timestamp, n: u32) {
        *self = self.at(now);
        self.tokens = (self.tokens + f64::from(n)).min(f64::from(self.capacity));
    }
}
