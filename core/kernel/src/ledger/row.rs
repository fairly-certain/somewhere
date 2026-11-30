//! Typed wire rows for the ownership ledger, with zero-allocation canonical byte sizing.

use std::io::{self, Write};

use jiff::Timestamp;
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};

use crate::id::OperationId;
use crate::owner::Resolution;
use crate::principal::{CapabilityName, IntentKey};

use super::Standing;

/// What a resource-naming View last observed of one resource: its state and when.
#[derive(Clone, Copy, Serialize)]
pub(super) struct Observed<'a> {
    at: Timestamp,
    live: bool,
    state: Option<&'a str>,
}

impl<'a> Observed<'a> {
    pub(super) fn new(at: Timestamp, live: bool, state: Option<&'a str>) -> Self {
        Self { at, live, state }
    }
}

/// A borrowed checkpoint row with the same JSON shape as [`super::Checkpoint`].
#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(super) enum CheckpointRow<'a> {
    None,
    Sealed {
        age_seconds: i64,
        at: Timestamp,
        #[serde(skip_serializing_if = "Option::is_none")]
        location: Option<&'a str>,
        operation: OperationId,
    },
}

#[derive(Serialize)]
pub(super) struct OwnerRow<'a> {
    pub(super) key: &'a IntentKey,
    pub(super) operation: OperationId,
    pub(super) since: Timestamp,
}

#[derive(Serialize)]
pub(super) struct ConfirmedRow<'a> {
    pub(super) at: Timestamp,
    pub(super) capability: &'a CapabilityName,
    pub(super) operation: OperationId,
    pub(super) summary: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct InFlightRow<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) budget_ends: Option<Timestamp>,
    pub(super) capability: &'a CapabilityName,
    pub(super) operation: OperationId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reopened_by: Option<&'static str>,
    pub(super) since: Timestamp,
    pub(super) state: &'static str,
}

struct ResolveTitle {
    resolution: Resolution,
    unknown: OperationId,
}

impl Serialize for ResolveTitle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.resolution {
            Resolution::ObserveAgain => serializer.collect_str(&format_args!(
                "Ask the provider about {} again",
                self.unknown
            )),
            Resolution::RetryUnderOriginalAttempt => serializer.collect_str(&format_args!(
                "Run {} again under its own attempt",
                self.unknown
            )),
            Resolution::ReleaseWithAbsence => {
                serializer.serialize_str("Release the resource as gone")
            }
        }
    }
}

#[derive(Serialize)]
struct ResolveArguments {
    resolution: &'static str,
    unknown: OperationId,
}

const RESOLVE_PREREQUISITES: [&str; 1] =
    ["evidence: what the resolution rests on, in the Intent's evidence member"];

#[derive(Clone, Copy)]
pub(super) struct ResolveAction {
    pub(super) owner: OperationId,
    pub(super) unknown: OperationId,
    pub(super) resolution: Resolution,
}

impl Serialize for ResolveAction {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(6))?;
        map.serialize_entry(
            "arguments",
            &ResolveArguments {
                resolution: self.resolution.as_str(),
                unknown: self.unknown,
            },
        )?;
        map.serialize_entry("capability", crate::owner::RESOLVE)?;
        map.serialize_entry("kind", "operation")?;
        map.serialize_entry("operation", &self.owner)?;
        map.serialize_entry("prerequisites", &RESOLVE_PREREQUISITES)?;
        map.serialize_entry(
            "title",
            &ResolveTitle {
                resolution: self.resolution,
                unknown: self.unknown,
            },
        )?;
        map.end()
    }
}

pub(super) struct FollowTitle(pub(super) OperationId);

impl Serialize for FollowTitle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("Follow {}", self.0))
    }
}

#[derive(Serialize)]
pub(super) struct FollowAction {
    pub(super) kind: &'static str,
    pub(super) operation: OperationId,
    pub(super) title: FollowTitle,
}

pub(super) struct AdoptArguments<'a> {
    pub(super) member: &'a str,
    pub(super) resource: &'a str,
}

impl Serialize for AdoptArguments<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(self.member, self.resource)?;
        map.end()
    }
}

pub(super) struct AdoptTitle<'a>(pub(super) &'a str);

impl Serialize for AdoptTitle<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("Adopt {} as it is", self.0))
    }
}

#[derive(Serialize)]
pub(super) struct AdoptAction<'a> {
    pub(super) arguments: AdoptArguments<'a>,
    pub(super) capability: &'a str,
    pub(super) kind: &'static str,
    pub(super) title: AdoptTitle<'a>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum NextAction<'a> {
    Resolve(ResolveAction),
    Follow(FollowAction),
    Adopt(AdoptAction<'a>),
}

pub(super) struct Resolutions(pub(super) &'static [Resolution]);

impl Serialize for Resolutions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for r in self.0 {
            seq.serialize_element(r.as_str())?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
pub(super) struct UnknownRow<'a> {
    pub(super) age_seconds: i64,
    pub(super) capability: &'a CapabilityName,
    pub(super) message: Option<&'a str>,
    pub(super) next_action: ResolveAction,
    pub(super) operation: OperationId,
    pub(super) reason: Option<&'a str>,
    pub(super) resolutions: Resolutions,
    pub(super) since: Timestamp,
}

#[derive(Serialize)]
pub(super) struct LedgerRow<'a> {
    pub(super) checkpoint: CheckpointRow<'a>,
    pub(super) confirmed: Option<ConfirmedRow<'a>>,
    pub(super) in_flight: Vec<InFlightRow<'a>>,
    pub(super) next_action: Option<NextAction<'a>>,
    pub(super) observed: Option<Observed<'a>>,
    pub(super) owner: Option<OwnerRow<'a>>,
    pub(super) resource: &'a str,
    pub(super) standing: Standing,
    pub(super) unknowns: Vec<UnknownRow<'a>>,
}

/// Counts UTF-8 bytes written without allocating.
struct ByteCount(usize);

impl Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Canonical JSON byte length of a `LedgerRow`, computed directly without allocating or
/// re-parsing a JSON string: every member name is fixed ASCII and every number is an `i64`.
pub(super) fn canonical_row_bytes(row: &LedgerRow<'_>) -> usize {
    let mut count = ByteCount(0);
    if serde_json::to_writer(&mut count, row).is_ok() {
        count.0
    } else {
        usize::MAX / 2
    }
}
