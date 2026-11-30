//! The one cursor (kernel.md, "One mechanism per noun"): (authority, epoch, seq). Its wire
//! form is an opaque string; the fixtures write it `daemon:epoch:seq`, and clients store and
//! return it without parsing it.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::id::DaemonId;

/// One authority's log position. The first entry is 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Seq(u64);

impl Seq {
    /// Before the first entry: a cursor at it reads the whole log.
    pub const ZERO: Seq = Seq(0);

    pub const fn new(seq: u64) -> Self {
        Self(seq)
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    /// The position after this one.
    pub fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

impl fmt::Display for Seq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A daemon epoch: one process lifetime of an authority, counted from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Epoch(u64);

impl Epoch {
    pub const FIRST: Epoch = Epoch(1);

    pub const fn new(epoch: u64) -> Self {
        Self(epoch)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for Epoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A position in one authority's log as one epoch wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cursor {
    pub authority: DaemonId,
    pub epoch: Epoch,
    pub seq: Seq,
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.authority, self.epoch, self.seq)
    }
}

/// Why a text is not a cursor this daemon wrote.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a cursor is authority:epoch:seq")]
pub struct ParseCursorError;

impl FromStr for Cursor {
    type Err = ParseCursorError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut parts = text.split(':');
        let (Some(authority), Some(epoch), Some(seq), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(ParseCursorError);
        };
        Ok(Self {
            authority: authority.parse().map_err(|_| ParseCursorError)?,
            epoch: Epoch(epoch.parse().map_err(|_| ParseCursorError)?),
            seq: Seq(seq.parse().map_err(|_| ParseCursorError)?),
        })
    }
}

impl Serialize for Cursor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Cursor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_round_trips_through_its_opaque_form() {
        let text = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:3:4188";
        let cursor: Cursor = text.parse().unwrap();
        assert_eq!(cursor.epoch, Epoch::new(3));
        assert_eq!(cursor.seq, Seq::new(4188));
        assert_eq!(cursor.to_string(), text);
        for bad in [
            "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:3",
            "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:3:4188:1",
            "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:x:4188",
            "cat_1:3:4",
        ] {
            assert_eq!(bad.parse::<Cursor>(), Err(ParseCursorError), "{bad}");
        }
    }
}
