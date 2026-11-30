//! Identities (fixtures decision 1): prefixed Crockford ULIDs. The kernel never reads a clock
//! or a random source itself: an ID is made from the instant it is given and the bits an
//! [`IdSource`] supplies, so a seeded source makes every ID of a scenario run the same.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::str::FromStr;

use jiff::Timestamp;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ulid::Ulid;

mod sealed {
    pub trait Sealed {}
}

/// What an [`Id`] identifies, written as its prefix. The set is closed.
pub trait Prefix: sealed::Sealed {
    /// The prefix with its underscore, such as `op_`.
    const PREFIX: &'static str;
}

macro_rules! prefixes {
    ($($(#[$doc:meta])* $name:ident = $prefix:literal),* $(,)?) => {$(
        $(#[$doc])*
        #[derive(Debug)]
        pub enum $name {}
        impl sealed::Sealed for $name {}
        impl Prefix for $name {
            const PREFIX: &'static str = $prefix;
        }
    )*};
}

prefixes! {
    /// An Operation.
    Op = "op_",
    /// A daemon: an authority.
    Dmn = "dmn_",
    /// A Lease.
    Ls = "ls_",
    /// A Decision.
    Dec = "dec_",
    /// Evidence: a retained artifact.
    Ev = "ev_",
}

/// A prefixed ULID: `op_01JBQ8M7A4C6E8G0J274N6Q8S0`.
pub struct Id<P: Prefix> {
    ulid: Ulid,
    prefix: PhantomData<fn() -> P>,
}

pub type OperationId = Id<Op>;
pub type DaemonId = Id<Dmn>;
pub type LeaseId = Id<Ls>;
pub type DecisionId = Id<Dec>;
pub type EvidenceId = Id<Ev>;

impl<P: Prefix> Id<P> {
    /// The ID for `at` with the low 80 bits of `random`.
    pub fn from_parts(at: Timestamp, random: u128) -> Self {
        let millis = u64::try_from(at.as_millisecond()).unwrap_or(0);
        Self {
            ulid: Ulid::from_parts(millis, random),
            prefix: PhantomData,
        }
    }
}

impl<P: Prefix> fmt::Display for Id<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", P::PREFIX, self.ulid)
    }
}

impl<P: Prefix> fmt::Debug for Id<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Why a text is not an ID of the expected kind.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseIdError {
    #[error("an ID of this kind starts with {0}")]
    Prefix(&'static str),
    #[error("an ID is a prefix and a 26-character Crockford ULID")]
    Ulid,
}

impl<P: Prefix> FromStr for Id<P> {
    type Err = ParseIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let rest = text
            .strip_prefix(P::PREFIX)
            .ok_or(ParseIdError::Prefix(P::PREFIX))?;
        // Only the canonical, upper-case form, so an ID has one spelling.
        if rest.bytes().any(|b| b.is_ascii_lowercase()) {
            return Err(ParseIdError::Ulid);
        }
        let ulid = Ulid::from_string(rest).map_err(|_| ParseIdError::Ulid)?;
        Ok(Self {
            ulid,
            prefix: PhantomData,
        })
    }
}

impl<P: Prefix> Clone for Id<P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: Prefix> Copy for Id<P> {}

impl<P: Prefix> PartialEq for Id<P> {
    fn eq(&self, other: &Self) -> bool {
        self.ulid == other.ulid
    }
}

impl<P: Prefix> Eq for Id<P> {}

impl<P: Prefix> PartialOrd for Id<P> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<P: Prefix> Ord for Id<P> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.ulid.cmp(&other.ulid)
    }
}

impl<P: Prefix> Hash for Id<P> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.ulid.hash(state);
    }
}

impl<P: Prefix> Serialize for Id<P> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de, P: Prefix> Deserialize<'de> for Id<P> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Where the kernel's random bits come from: seeded in scenarios and tests, the system's in
/// `forged`.
pub trait IdSource: Send + fmt::Debug {
    /// Bits for one ID; the low 80 are used.
    fn random(&mut self) -> u128;
}

/// An [`IdSource`] over a `StdRng`.
#[derive(Debug)]
pub struct RngIds(StdRng);

impl RngIds {
    /// A source that gives the same IDs for the same seed.
    pub fn seeded(seed: u64) -> Self {
        Self(StdRng::seed_from_u64(seed))
    }

    /// A source seeded from the operating system.
    pub fn from_system() -> Self {
        Self(rand::make_rng::<StdRng>())
    }
}

impl IdSource for RngIds {
    fn random(&mut self) -> u128 {
        self.0.random()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fixture_id_parses_and_prints_unchanged() {
        for text in [
            "op_01JBQ8M7A4C6E8G0J274N6Q8S0",
            "op_01JBQ9E4G6J870N2Q4S688W0Y2",
        ] {
            let id: OperationId = text.parse().unwrap();
            assert_eq!(id.to_string(), text);
        }
        let lease: LeaseId = "ls_01JBQ8M7A9B1D3F5H7K9M1P3R5".parse().unwrap();
        assert_eq!(
            serde_json::to_string(&lease).unwrap(),
            "\"ls_01JBQ8M7A9B1D3F5H7K9M1P3R5\""
        );
    }

    #[test]
    fn a_prefix_names_one_kind() {
        assert_eq!(
            "ls_01JBQ8M7A9B1D3F5H7K9M1P3R5".parse::<OperationId>(),
            Err(ParseIdError::Prefix("op_"))
        );
        assert_eq!(
            "op_01jbq8m7a4c6e8g0j274n6q8s0".parse::<OperationId>(),
            Err(ParseIdError::Ulid)
        );
        assert_eq!("op_short".parse::<OperationId>(), Err(ParseIdError::Ulid));
    }

    #[test]
    fn a_seeded_source_gives_the_same_ids_ordered_by_time() {
        let at: Timestamp = "2026-11-03T15:04:05.012Z".parse().unwrap();
        let later: Timestamp = "2026-11-03T15:04:06Z".parse().unwrap();
        let mut a = RngIds::seeded(7);
        let mut b = RngIds::seeded(7);
        let first = OperationId::from_parts(at, a.random());
        assert_eq!(first, OperationId::from_parts(at, b.random()));
        assert!(OperationId::from_parts(later, a.random()) > first);
    }
}
