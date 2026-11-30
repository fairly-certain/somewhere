//! The numbers an effect presents and the kernel counts: fences, restarts, interaction
//! attempts and the attempt identity (ownership design, decision 2).

use std::fmt;
use std::num::{NonZeroU8, NonZeroU32};

use serde::{Deserialize, Serialize, Serializer};

use crate::id::OperationId;

/// A fencing number: monotonic per resource. It has no public constructor and no
/// arithmetic. It is compared, presented and stored, never computed outside the Lease table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fence(u64);

impl Fence {
    /// The fence a resource's first Lease takes.
    pub(crate) const FIRST: Fence = Fence(1);

    /// A fence the Lease table stored.
    pub(crate) fn stored(value: u64) -> Self {
        Self(value)
    }

    /// The fence after this one, for the next holder of the same resource.
    pub(crate) fn following(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    /// The number, for storage and the wire.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl Serialize for Fence {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0)
    }
}

/// A fence read back from the wire, as a provider process receives the attempt it runs under
/// (K2). It is still never computed: it is the number the Lease table presented.
impl<'de> Deserialize<'de> for Fence {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        u64::deserialize(deserializer).map(Self)
    }
}

impl fmt::Display for Fence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Resumes of an Operation after process loss: the count of its `effect_begun` entries
/// less one.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct RestartCount(u32);

impl RestartCount {
    pub const ZERO: RestartCount = RestartCount(0);

    pub const fn new(count: u32) -> Self {
        Self(count)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

/// How many resumes an Operation may have before it ends `faulted`: five by default, and a
/// capability may lower it (fixtures decision 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RestartLimit(NonZeroU8);

impl RestartLimit {
    pub const DEFAULT: RestartLimit = RestartLimit(match NonZeroU8::new(5) {
        Some(five) => five,
        None => NonZeroU8::MIN,
    });

    /// A limit of `limit` resumes; a capability may lower the default, never raise it.
    pub fn lowered(limit: NonZeroU8) -> Self {
        Self(limit.min(Self::DEFAULT.0))
    }

    pub fn get(self) -> u8 {
        self.0.get()
    }

    /// Whether `restarts` has reached the limit, so the next loss faults the Operation.
    pub fn reached(self, restarts: RestartCount) -> bool {
        restarts.get() >= u32::from(self.0.get())
    }
}

impl Default for RestartLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An interaction's attempt under its waiting Operation: `attempt-1`, `attempt-2`, ...
/// (fixtures decision 1). Its subject is `attempt:<n>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AttemptNo(NonZeroU32);

impl AttemptNo {
    pub const FIRST: AttemptNo = AttemptNo(NonZeroU32::MIN);

    pub fn new(n: NonZeroU32) -> Self {
        Self(n)
    }

    pub fn get(self) -> u32 {
        self.0.get()
    }

    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    /// The answer's Intent key: `attempt-<n>`.
    pub fn key(self) -> String {
        format!("attempt-{}", self.0)
    }
}

/// The attempt identity an effect presents: the Operation, which run of it, and the fence
/// of the busy claim it runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Attempt {
    pub operation: OperationId,
    pub restart: RestartCount,
    pub fence: Fence,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capability_may_lower_the_restart_limit_but_never_raise_it() {
        assert_eq!(RestartLimit::default().get(), 5);
        let two = NonZeroU8::new(2).unwrap();
        assert_eq!(RestartLimit::lowered(two).get(), 2);
        assert_eq!(RestartLimit::lowered(NonZeroU8::MAX).get(), 5);
        assert!(!RestartLimit::default().reached(RestartCount::new(4)));
        assert!(RestartLimit::default().reached(RestartCount::new(5)));
    }

    #[test]
    fn an_attempt_is_keyed_by_its_number() {
        assert_eq!(AttemptNo::FIRST.next().key(), "attempt-2");
    }
}
