//! The closed sets the compiler matches exhaustively: an Operation's state, its wait
//! subjects and policy, and its retention.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::attempt::AttemptNo;
use crate::id::{DaemonId, LeaseId, OperationId};
use crate::reason::Reason;

/// An Operation's state. `Terminal` is its own type, so settling takes a `Terminal` and
/// cannot settle an Operation into `Running`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationState {
    Live(Live),
    Settled(Terminal),
}

/// The states an Operation passes through before it settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Live {
    Accepted,
    Running,
    Waiting,
    /// Its own work is done; owned children or Leases are still settling.
    Completing,
}

/// The states an Operation ends in. `Failed` and `Faulted` name their reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Terminal {
    Succeeded,
    Failed(Reason),
    Cancelled,
    Faulted(Reason),
    OutcomeUnknown,
}

/// A terminal state as a result entry writes it, without its reason, which the result's
/// error carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalKind {
    Succeeded,
    Failed,
    Cancelled,
    Faulted,
    OutcomeUnknown,
}

impl TerminalKind {
    /// The state as the contract spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            TerminalKind::Succeeded => "succeeded",
            TerminalKind::Failed => "failed",
            TerminalKind::Cancelled => "cancelled",
            TerminalKind::Faulted => "faulted",
            TerminalKind::OutcomeUnknown => "outcome_unknown",
        }
    }
}

impl Terminal {
    pub fn kind(&self) -> TerminalKind {
        match self {
            Terminal::Succeeded => TerminalKind::Succeeded,
            Terminal::Failed(_) => TerminalKind::Failed,
            Terminal::Cancelled => TerminalKind::Cancelled,
            Terminal::Faulted(_) => TerminalKind::Faulted,
            Terminal::OutcomeUnknown => TerminalKind::OutcomeUnknown,
        }
    }

    /// The reason a failure or a fault names.
    pub fn reason(&self) -> Option<&Reason> {
        match self {
            Terminal::Failed(reason) | Terminal::Faulted(reason) => Some(reason),
            Terminal::Succeeded | Terminal::Cancelled | Terminal::OutcomeUnknown => None,
        }
    }
}

impl OperationState {
    /// The contract's spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            OperationState::Live(Live::Accepted) => "accepted",
            OperationState::Live(Live::Running) => "running",
            OperationState::Live(Live::Waiting) => "waiting",
            OperationState::Live(Live::Completing) => "completing",
            OperationState::Settled(Terminal::Succeeded) => "succeeded",
            OperationState::Settled(Terminal::Failed(_)) => "failed",
            OperationState::Settled(Terminal::Cancelled) => "cancelled",
            OperationState::Settled(Terminal::Faulted(_)) => "faulted",
            OperationState::Settled(Terminal::OutcomeUnknown) => "outcome_unknown",
        }
    }

    pub fn is_settled(&self) -> bool {
        matches!(self, OperationState::Settled(_))
    }
}

/// What recovery may do with an effect (kernel.md, the effect class table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectClass {
    RepeatableRead,
    IdempotentWrite,
    ReconcilableWrite,
    NonReplayable,
}

impl EffectClass {
    pub fn as_str(self) -> &'static str {
        match self {
            EffectClass::RepeatableRead => "repeatable_read",
            EffectClass::IdempotentWrite => "idempotent_write",
            EffectClass::ReconcilableWrite => "reconcilable_write",
            EffectClass::NonReplayable => "non_replayable",
        }
    }
}

/// How a wait over several subjects wakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitPolicy {
    /// The first satisfied subject.
    Any,
    /// The first failed child, or every subject.
    FailFast,
    /// Every subject.
    AllSettled,
}

/// What a waiter waits on. The prefix names the kind; any prefix the kernel does not own is
/// an external event.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WaitSubject {
    /// `operation:<id>:settled`: a child's settlement.
    OperationSettled(OperationId),
    /// `operation:<id>:read`: the next result a recurring read records.
    OperationRead(OperationId),
    /// `operation:<id>:trigger`: a trigger delivered to a recurring Operation, which
    /// schedules its next read now. Only the read decides what changed.
    OperationTrigger(OperationId),
    /// `lease:<id>:released`: a Lease's release.
    LeaseReleased(LeaseId),
    /// `lease:<id>:fenced`: the event a fenced holder's journal records (fixtures decision
    /// 36).
    LeaseFenced(LeaseId),
    /// `attempt:<operation>/attempt-<n>`: the answer to an Operation's ask or interaction,
    /// whose key is `attempt-<n>` (fixtures decision 9). No other spelling is a subject.
    Attempt(OperationId, AttemptNo),
    /// `time:<instant>`: an instant.
    Time(Timestamp),
    /// `daemon:<id>:reachable`: an authority becoming reachable.
    DaemonReachable(DaemonId),
    /// `resource:<id>:released`: the release of a resource its owner holds, which a
    /// releasing Operation's settlement or a person's resolution delivers (crate::owner).
    ResourceReleased(String),
    /// Any other prefix: an external event such as a pipeline finishing.
    External(ExternalSubject),
}

/// An external event's subject: any text whose prefix the kernel does not own.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalSubject(String);

impl ExternalSubject {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The kind a wait's `on` names, read from its first subject's prefix (fixtures decision
/// 18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitKind {
    Children,
    Lease,
    Input,
    Time,
    Authority,
    Event,
}

impl WaitSubject {
    pub fn kind(&self) -> WaitKind {
        match self {
            WaitSubject::OperationSettled(_) | WaitSubject::OperationRead(_) => WaitKind::Children,
            WaitSubject::OperationTrigger(_) => WaitKind::Event,
            WaitSubject::LeaseReleased(_) | WaitSubject::LeaseFenced(_) => WaitKind::Lease,
            WaitSubject::Attempt(..) => WaitKind::Input,
            WaitSubject::Time(_) => WaitKind::Time,
            WaitSubject::DaemonReachable(_) => WaitKind::Authority,
            WaitSubject::ResourceReleased(_) => WaitKind::Lease,
            WaitSubject::External(_) => WaitKind::Event,
        }
    }

    /// The instant of a `time:` subject.
    pub fn instant(&self) -> Option<Timestamp> {
        match self {
            WaitSubject::Time(at) => Some(*at),
            WaitSubject::OperationSettled(_)
            | WaitSubject::OperationRead(_)
            | WaitSubject::OperationTrigger(_)
            | WaitSubject::LeaseReleased(_)
            | WaitSubject::LeaseFenced(_)
            | WaitSubject::Attempt(..)
            | WaitSubject::DaemonReachable(_)
            | WaitSubject::ResourceReleased(_)
            | WaitSubject::External(_) => None,
        }
    }
}

impl fmt::Display for WaitSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WaitSubject::OperationSettled(id) => write!(f, "operation:{id}:settled"),
            WaitSubject::OperationRead(id) => write!(f, "operation:{id}:read"),
            WaitSubject::OperationTrigger(id) => write!(f, "operation:{id}:trigger"),
            WaitSubject::LeaseReleased(id) => write!(f, "lease:{id}:released"),
            WaitSubject::LeaseFenced(id) => write!(f, "lease:{id}:fenced"),
            WaitSubject::Attempt(operation, n) => write!(f, "attempt:{operation}/{}", n.key()),
            WaitSubject::Time(at) => write!(f, "time:{at}"),
            WaitSubject::DaemonReachable(id) => write!(f, "daemon:{id}:reachable"),
            WaitSubject::ResourceReleased(id) => write!(f, "resource:{id}:released"),
            WaitSubject::External(subject) => f.write_str(&subject.0),
        }
    }
}

/// Why a text is not a wait subject: a prefix the kernel owns with a malformed rest.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a wait subject of its prefix's form")]
pub struct ParseSubjectError(String);

impl FromStr for WaitSubject {
    type Err = ParseSubjectError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || ParseSubjectError(text.to_owned());
        let (prefix, rest) = text.split_once(':').ok_or_else(bad)?;
        let parsed = match prefix {
            "operation" => match rest.rsplit_once(':') {
                Some((id, "settled")) => {
                    WaitSubject::OperationSettled(id.parse().map_err(|_| bad())?)
                }
                Some((id, "read")) => WaitSubject::OperationRead(id.parse().map_err(|_| bad())?),
                Some((id, "trigger")) => {
                    WaitSubject::OperationTrigger(id.parse().map_err(|_| bad())?)
                }
                _ => return Err(bad()),
            },
            "lease" => match rest.rsplit_once(':') {
                Some((id, "released")) => {
                    WaitSubject::LeaseReleased(id.parse().map_err(|_| bad())?)
                }
                Some((id, "fenced")) => WaitSubject::LeaseFenced(id.parse().map_err(|_| bad())?),
                _ => return Err(bad()),
            },
            "attempt" => {
                let (operation, key) = rest.split_once('/').ok_or_else(bad)?;
                let operation = operation.parse().map_err(|_| bad())?;
                let n: std::num::NonZeroU32 = key
                    .strip_prefix("attempt-")
                    .ok_or_else(bad)?
                    .parse()
                    .map_err(|_| bad())?;
                WaitSubject::Attempt(operation, AttemptNo::new(n))
            }
            "time" => WaitSubject::Time(rest.parse().map_err(|_| bad())?),
            "daemon" => match rest.rsplit_once(':') {
                Some((id, "reachable")) => {
                    WaitSubject::DaemonReachable(id.parse().map_err(|_| bad())?)
                }
                _ => return Err(bad()),
            },
            "resource" => match rest.rsplit_once(':') {
                Some((id, "released")) if !id.is_empty() => {
                    WaitSubject::ResourceReleased(id.to_owned())
                }
                _ => return Err(bad()),
            },
            _ if !prefix.is_empty() && !rest.is_empty() => {
                WaitSubject::External(ExternalSubject(text.to_owned()))
            }
            _ => return Err(bad()),
        };
        Ok(parsed)
    }
}

impl Serialize for WaitSubject {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for WaitSubject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// How much of a recurring Operation's history the log keeps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Retention {
    /// Every entry: a write's retention.
    #[default]
    Full,
    /// The newest result, a change counter and the previous distinct result.
    LatestOnly,
}

impl Retention {
    pub fn is_full(&self) -> bool {
        *self == Retention::Full
    }
}

/// A person's reply to an ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// Allow this question once.
    Once,
    /// Allow it and save a pattern that allows the same question again.
    Always,
    /// Refuse it.
    Reject,
}

/// What a capability does with a steer or queue while its Operation is busy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WhenBusy {
    Steer,
    Queue,
    #[default]
    Reject,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_subject_prints_and_parses_its_prefix_form() {
        for text in [
            "operation:op_01JBQ8M7A4C6E8G0J274N6Q8S0:settled",
            "operation:op_01JBQ8M7A4C6E8G0J274N6Q8S0:read",
            "operation:op_01JBQ8M7A4C6E8G0J274N6Q8S0:trigger",
            "lease:ls_01JBQ8M7A9B1D3F5H7K9M1P3R5:released",
            "lease:ls_01JBQ8M7A9B1D3F5H7K9M1P3R5:fenced",
            "attempt:op_01JBQ9A2C3F5H7K9M1P3R5T7V9/attempt-2",
            "time:2026-11-03T16:00:10Z",
            "daemon:dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:reachable",
            "gitlab:pipeline:4412:finished",
        ] {
            let subject: WaitSubject = text.parse().unwrap();
            assert_eq!(subject.to_string(), text);
        }
        let external: WaitSubject = "gitlab:pipeline:4412:finished".parse().unwrap();
        assert_eq!(external.kind(), WaitKind::Event);
        let time: WaitSubject = "time:2026-11-03T16:00:10Z".parse().unwrap();
        assert_eq!(time.kind(), WaitKind::Time);
        assert!(time.instant().is_some());
    }

    #[test]
    fn a_prefix_the_kernel_owns_refuses_a_malformed_rest() {
        for text in [
            "operation:op_01JBQ8M7A4C6E8G0J274N6Q8S0:done",
            "operation:nothing:settled",
            "lease:ls_01JBQ8M7A9B1D3F5H7K9M1P3R5",
            "attempt:0",
            "attempt:2",
            "attempt:op_01JBQ9A2C3F5H7K9M1P3R5T7V9/2",
            "attempt:op_01JBQ9A2C3F5H7K9M1P3R5T7V9/attempt-0",
            "attempt:op_01JBQ9A2C3F5H7K9M1P3R5T7V9",
            "time:yesterday",
            "daemon:dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
            "no-prefix",
            ":empty",
        ] {
            assert!(text.parse::<WaitSubject>().is_err(), "{text}");
        }
    }

    #[test]
    fn states_use_the_contract_spelling() {
        assert_eq!(
            OperationState::Settled(Terminal::OutcomeUnknown).as_str(),
            "outcome_unknown"
        );
        assert_eq!(
            serde_json::to_string(&EffectClass::ReconcilableWrite).unwrap(),
            "\"reconcilable_write\""
        );
        assert_eq!(
            serde_json::to_string(&WaitPolicy::FailFast).unwrap(),
            "\"fail_fast\""
        );
    }
}
