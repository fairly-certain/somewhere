//! Identities and constraints: a provider kind and a configured instance, a resource with
//! its provider-shaped ID and Generation, the actions providers name and the lifecycle
//! actions a resource takes, and the platform constraints a kind declares and an instance
//! may narrow.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

/// Why a name cannot be an identity.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what} {value:?} must be 1 to 64 characters of a-z, 0-9, '-', '_' and '.'")]
pub struct InvalidIdentity {
    pub what: &'static str,
    pub value: String,
}

fn checked(what: &'static str, value: String) -> Result<String, InvalidIdentity> {
    let ok = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b));
    if ok {
        Ok(value)
    } else {
        Err(InvalidIdentity { what, value })
    }
}

macro_rules! name_type {
    ($(#[$doc:meta])* $name:ident, $what:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, InvalidIdentity> {
                checked($what, value.into()).map(Self)
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidIdentity;

            fn try_from(value: String) -> Result<Self, InvalidIdentity> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

name_type!(
    /// A provider kind: `fake`, `firecracker`, `apple`.
    ProviderKind,
    "a provider kind"
);
name_type!(
    /// A configured provider instance's ID, unique on its daemon.
    InstanceId,
    "a provider instance ID"
);

/// A resource's ID as its provider shapes it. Opaque to everything but the provider.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResourceId(pub String);

impl fmt::Display for ResourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A resource's Generation: monotonic per provider, moved by every change the provider
/// makes, so a recreated resource with the same name never reads an earlier Generation.
/// It is the kernel's resource Generation subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResourceGeneration(pub u64);

impl fmt::Display for ResourceGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A guest's operating system and architecture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

/// One resource as an instance observes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub id: ResourceId,
    pub name: String,
    /// The provider's own identity for it, where it has one apart from the ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub generation: ResourceGeneration,
    /// Written as two members: `state`, the state's word as before K1, and `state_kind`, the
    /// variant of a state that is neither stopped nor running.
    #[serde(flatten, with = "stored_state")]
    pub state: MachineState,
    pub platform: Platform,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    /// The lifecycle actions the instance takes on this resource, whatever its state now.
    /// The kind sets it: an action left out is refused with
    /// `SW_PROVIDER_ACTION_UNSUPPORTED`, and a row offers a wake or a sleep only from
    /// this set. A receipt written before the set existed reads as taking none.
    #[serde(default)]
    pub actions: BTreeSet<LifecycleAction>,
    /// When the instance measured the machine idle from, by the measure its kind keeps,
    /// none when it measures no idleness or the machine is in use. The idle sweep stops a
    /// machine only on this measure, never on one of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_since: Option<jiff::Timestamp>,
    /// Why the instance manages the resource, set by a kind that manages resources for more
    /// than one reason; none for a kind that lists everything it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    /// The host directory the machine is given as its broker channel (track D's D2), as the
    /// kind reads it back from the machine itself; none for a machine given none. A machine
    /// made again under the same name is given another directory, so the channel names the
    /// machine's incarnation as well as its socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// The machine's guest IP address as the provider observes it, when running and reachable
    /// over a host-visible network; none when stopped or unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Provider-opaque key-value metadata tags attached to the resource (such as ownership
    /// markers, TTL policy tags, or billing scope annotations).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// What the daemon's idle policy does to a running machine after its idle timeout elapses.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IdleAction {
    /// Stop the machine so its disk persists and compute billing pauses.
    #[default]
    Stop,
    /// Delete the machine outright.
    Delete,
}

impl IdleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            IdleAction::Stop => "stop",
            IdleAction::Delete => "delete",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "stop" => Some(Self::Stop),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }

    pub fn is_default(&self) -> bool {
        *self == Self::Stop
    }
}

impl fmt::Display for IdleAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a provider's server-side TTL or lease reaper does when a resource's TTL expires.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ReapAction {
    /// Stop or pause the resource when its server-side TTL elapses.
    #[default]
    Stop,
    /// Delete the resource when its server-side TTL elapses.
    Delete,
}

impl ReapAction {
    pub fn as_str(self) -> &'static str {
        match self {
            ReapAction::Stop => "stop",
            ReapAction::Delete => "delete",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "stop" => Some(Self::Stop),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
}

impl fmt::Display for ReapAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A listed machine's state as its kind reports it. Each kind maps its own state words to one
/// of these. A variant that is not stopped or running keeps the provider's word, so a machines
/// row shows the word the provider used.
///
/// A [`Resource`] writes it as two members (the store rule, F81: additions only). `state` is
/// always the word, a JSON string, as before K1. `state_kind` is a new optional member that
/// names the variant of a paused, moving or broken state, and is left out for a stopped or
/// running one. On its own a state is written as its word alone, as a state was before K1.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MachineState {
    Stopped,
    Running,
    /// Suspended by the provider, in its own word: paused, suspended. No verb acts on it.
    Paused {
        native: String,
    },
    /// The provider is moving it between states, in its own word: restarting, removing.
    Moving {
        native: String,
    },
    /// The provider holds it and cannot run it, in its own word: dead. Only delete acts on it.
    Broken {
        native: String,
    },
}

impl MachineState {
    /// The state a receipt written before K1 holds as a word (the store rule, F81):
    /// `running` and `stopped` as before, and any other word moving, with that word.
    pub fn from_word(word: &str) -> Self {
        match word {
            "running" => MachineState::Running,
            "stopped" => MachineState::Stopped,
            other => MachineState::Moving {
                native: other.to_owned(),
            },
        }
    }

    /// The word a machines row shows: `stopped`, `running`, or the provider's own.
    pub fn word(&self) -> &str {
        match self {
            MachineState::Stopped => "stopped",
            MachineState::Running => "running",
            MachineState::Paused { native }
            | MachineState::Moving { native }
            | MachineState::Broken { native } => native,
        }
    }
}

impl fmt::Display for MachineState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// Whether an instance lists a machine, and in which state: what a verb's admission reads
/// ([`Verb::admits`](crate::Verb::admits)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    Unlisted,
    Listed(MachineState),
}

impl Standing {
    /// The word a refusal names: `unlisted`, or the state's own.
    pub fn word(&self) -> &str {
        match self {
            Standing::Unlisted => "unlisted",
            Standing::Listed(state) => state.word(),
        }
    }
}

impl fmt::Display for Standing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// On its own, a state is its word, a JSON string.
impl Serialize for MachineState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

/// On its own, a state is read from its word, as a receipt from before K1 holds it.
impl<'de> Deserialize<'de> for MachineState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|word| MachineState::from_word(&word))
    }
}

/// A resource's state as its two members, `state` and `state_kind`.
mod stored_state {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{MachineState, StoredState};

    pub(super) fn serialize<S: Serializer>(
        state: &MachineState,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        StoredState::from(state.clone()).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<MachineState, D::Error> {
        StoredState::deserialize(deserializer).map(MachineState::from)
    }
}

/// The `state_kind` values: the variant of a state that is neither stopped nor running.
const KIND_PAUSED: &str = "paused";
const KIND_MOVING: &str = "moving";
const KIND_BROKEN: &str = "broken";

/// How a state is written and read: its word, and the variant's kind when the word alone does
/// not say it. A word with no kind reads as a receipt from before K1 does. A kind this build
/// does not know reads as a machine moving, in its word, never as an error.
#[derive(Serialize, Deserialize)]
struct StoredState {
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state_kind: Option<String>,
}

impl From<MachineState> for StoredState {
    fn from(state: MachineState) -> Self {
        let (state, kind) = match state {
            MachineState::Stopped => ("stopped".to_owned(), None),
            MachineState::Running => ("running".to_owned(), None),
            MachineState::Paused { native } => (native, Some(KIND_PAUSED)),
            MachineState::Moving { native } => (native, Some(KIND_MOVING)),
            MachineState::Broken { native } => (native, Some(KIND_BROKEN)),
        };
        StoredState {
            state,
            state_kind: kind.map(str::to_owned),
        }
    }
}

impl From<StoredState> for MachineState {
    fn from(stored: StoredState) -> Self {
        let native = stored.state;
        match stored.state_kind.as_deref() {
            None => MachineState::from_word(&native),
            Some(KIND_PAUSED) => MachineState::Paused { native },
            Some(KIND_BROKEN) => MachineState::Broken { native },
            Some(_) => MachineState::Moving { native },
        }
    }
}

/// Why an instance manages a resource. A kind whose runtime also holds technical guests,
/// such as builders and verification clones, lists only the resources it has a reason for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Provenance {
    /// The instance's configuration names it: a machine imported before the runtime recorded
    /// where machines come from, admitted by the host's explicit choice.
    ConfiguredImport,
    /// Cloned from a published base, as the runtime's record of the clone says, so it is
    /// managed without any configuration.
    PublishedClone(CloneSource),
}

/// The publication a clone was made from and the capture behind it, independent of the
/// current base (the contract's `CloneSource`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneSource {
    pub publication_id: String,
    pub candidate_id: String,
    /// The disk generation the clone copied.
    pub generation_id: String,
    pub seal_id: String,
    /// The bootstrap image the base was built on; it does not identify later database
    /// content.
    pub bootstrap_image_sha256: String,
}

/// A lifecycle action an instance takes on one resource: a cold start or a stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleAction {
    Start,
    Stop,
}

impl LifecycleAction {
    pub const ALL: [LifecycleAction; 2] = [LifecycleAction::Start, LifecycleAction::Stop];

    /// Both actions, as a kind that starts and stops a resource sets them.
    pub fn both() -> BTreeSet<LifecycleAction> {
        Self::ALL.into_iter().collect()
    }

    /// The lifecycle action `action` names, or none for any other action.
    pub fn of(action: &Action) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.action() == *action)
    }

    /// The action a transition request and a refusal name.
    pub fn action(self) -> Action {
        match self {
            LifecycleAction::Start => Action::START,
            LifecycleAction::Stop => Action::STOP,
        }
    }

    /// The action that undoes this one.
    pub fn undo(self) -> Self {
        match self {
            LifecycleAction::Start => LifecycleAction::Stop,
            LifecycleAction::Stop => LifecycleAction::Start,
        }
    }
}

impl fmt::Display for LifecycleAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.action().as_str())
    }
}

/// An action a provider performs or refuses, as receipts, refusals and faults name it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Action(Cow<'static, str>);

impl Action {
    pub const CREATE: Action = Action::new("create");
    pub const DELETE: Action = Action::new("delete");
    pub const START: Action = Action::new("start");
    pub const STOP: Action = Action::new("stop");
    /// A capture of a stopped machine, as refusals, faults and a provider's own record name
    /// it. `machine.checkpoint.v1` asks for it through `Captures`.
    pub const CHECKPOINT: Action = Action::new("checkpoint");
    /// A machine made from a capture, or put back to one, as refusals and faults name it.
    pub const RESTORE: Action = Action::new("restore");
    /// A capture removed from its instance, as refusals and faults name it.
    pub const RETIRE: Action = Action::new("retire");
    /// An inventory read, as a fault names it.
    pub const INVENTORY: Action = Action::new("inventory");
    /// An exec session, as a fault names it.
    pub const EXEC: Action = Action::new("exec");

    pub const fn new(action: &'static str) -> Self {
        Self(Cow::Borrowed(action))
    }

    /// An action named at run time, such as a transition a caller asks for.
    pub fn named(action: impl Into<String>) -> Self {
        Self(Cow::Owned(action.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// How strongly an instance isolates its resources, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Isolation {
    Process,
    Container,
    Vm,
}

/// Whether a resource keeps its disk across stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Persistence {
    Persistent,
    Ephemeral,
}

/// Whether an instance creates resources or only runs on resources it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Allocation {
    Allocate,
    Enroll,
}

/// A kind's platform constraints, which an instance may narrow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constraints {
    /// The guest architectures it can run.
    pub architectures: Vec<String>,
    pub isolation: Isolation,
    pub persistence: Persistence,
    /// The most memory one resource may have; none when unstated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mib: Option<u32>,
    pub allocation: Allocation,
    /// The hosts, `<os>/<arch>`, an instance can run on; any when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Its machines can be given a broker channel: a host directory bound into the machine,
    /// where the broker's socket for that machine opens (track D's D2). A kind that cannot
    /// refuses a spec with a channel before any effect.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub channel: bool,
}

impl Constraints {
    /// The constraint `spec` breaks, named, or none when the spec fits.
    pub fn refuses(&self, spec: &Spec) -> Option<String> {
        if let Some(arch) = &spec.arch
            && !self.architectures.iter().any(|a| a == arch)
        {
            return Some(format!(
                "architectures: {} (asked {arch})",
                self.architectures.join(", ")
            ));
        }
        match (self.max_memory_mib, spec.memory_mib) {
            (Some(max), Some(asked)) if asked > max => {
                Some(format!("max_memory_mib: {max} (asked {asked})"))
            }
            _ if spec.channel.is_some() && !self.channel => {
                Some("channel: none (its machines take no broker channel)".into())
            }
            _ => None,
        }
    }
}

/// What a create asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// A named base or template source the provider allocates from when it holds more than
    /// one; none for the instance's default base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The host directory the machine is given as its broker channel, made before the
    /// create; none for no channel. A kind whose constraints take no channel refuses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_instance_id_is_a_plain_name() {
        assert!(InstanceId::new("apple").is_ok());
        assert!(InstanceId::new("boat-eu").is_ok());
        assert!(InstanceId::new("").is_err());
        assert!(InstanceId::new("Apple").is_err());
        assert!(InstanceId::new("a/b").is_err());
        assert!(serde_json::from_str::<InstanceId>("\"has space\"").is_err());
    }

    #[test]
    fn a_spec_outside_the_constraints_names_the_constraint() {
        let constraints = Constraints {
            architectures: vec!["arm64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: Some(8192),
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        };
        let arch = Spec {
            arch: Some("riscv64".into()),
            ..Spec::default()
        };
        assert!(
            constraints
                .refuses(&arch)
                .is_some_and(|c| c.contains("architectures"))
        );
        let memory = Spec {
            memory_mib: Some(8193),
            ..Spec::default()
        };
        assert!(
            constraints
                .refuses(&memory)
                .is_some_and(|c| c.contains("memory"))
        );
        assert_eq!(constraints.refuses(&Spec::default()), None);
    }

    #[test]
    fn a_lifecycle_action_is_the_action_it_names() {
        for action in LifecycleAction::ALL {
            assert_eq!(LifecycleAction::of(&action.action()), Some(action));
            assert_eq!(action.undo().undo(), action);
            assert_eq!(
                serde_json::to_value(action).unwrap(),
                serde_json::Value::String(action.to_string())
            );
        }
        assert_eq!(LifecycleAction::of(&Action::new("snapshot.memory")), None);
        let old = r#"{"id":"res_x","name":"x","generation":1,"state":"stopped","platform":{"os":"linux","arch":"arm64"}}"#;
        let read: Resource = serde_json::from_str(old).unwrap();
        assert!(
            read.actions.is_empty(),
            "a receipt without the set takes none"
        );
    }

    /// A resource as a receipt holds it, with `state` and `state_kind` as given.
    fn resource_json(state: &str, kind: Option<&str>) -> String {
        let kind = kind.map_or_else(String::new, |k| format!(r#","state_kind":"{k}""#));
        format!(
            r#"{{"id":"res_docker_m","name":"m","external_id":"c0","generation":1762858800000000,"state":"{state}"{kind},"platform":{{"os":"linux","arch":"x86_64"}},"actions":["start","stop"]}}"#
        )
    }

    fn read_state(state: &str, kind: Option<&str>) -> MachineState {
        serde_json::from_str::<Resource>(&resource_json(state, kind))
            .expect("a receipt's resource")
            .state
    }

    /// Every state a kind can report, one of each variant.
    fn every_variant() -> [MachineState; 5] {
        [
            MachineState::Stopped,
            MachineState::Running,
            MachineState::Paused {
                native: "suspended".into(),
            },
            MachineState::Moving {
                native: "restarting".into(),
            },
            MachineState::Broken {
                native: "dead".into(),
            },
        ]
    }

    fn resource_in(state: MachineState) -> Resource {
        Resource {
            id: ResourceId("res_docker_m".into()),
            name: "m".into(),
            external_id: None,
            generation: ResourceGeneration(1),
            state,
            platform: Platform::default(),
            memory_mib: None,
            actions: BTreeSet::new(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: BTreeMap::new(),
        }
    }

    /// The store rule (F81): a receipt written before K1 holds its resource's state as a
    /// word with no `state_kind`. The reader takes `running` and `stopped` as before and any
    /// other word as a machine moving, keeping the word. These are the words the M6 kinds
    /// wrote: Docker's statuses, the Firecracker runtime's observations and Apple's tools'.
    #[test]
    fn a_receipt_from_before_k1_reads_its_state_word() {
        let read = |word: &str| read_state(word, None);
        assert_eq!(read("running"), MachineState::Running);
        assert_eq!(read("stopped"), MachineState::Stopped);
        for word in [
            "paused",
            "restarting",
            "removing",
            "dead",
            "unrecorded",
            "suspended",
            "suspending",
            "resuming",
            "starting",
            "stopping",
            "failed",
            "destroying",
            "destroyed",
            "unknown",
        ] {
            assert_eq!(
                read(word),
                MachineState::Moving {
                    native: word.into()
                },
                "{word}"
            );
            assert_eq!(read(word).word(), word, "a row shows the word it was");
        }
    }

    /// A resource this build writes reads back with the state it had.
    #[test]
    fn a_state_reads_back_as_it_was_written() {
        for state in every_variant() {
            let written = serde_json::to_value(resource_in(state.clone())).expect("written");
            let read: Resource = serde_json::from_value(written.clone()).expect("read");
            assert_eq!(read.state, state, "{written}");
        }
    }

    /// `state` keeps its JSON type, a string holding the word, whatever the variant, so an
    /// older build and a client read it as before. Only a paused, moving or broken state adds
    /// `state_kind`.
    #[test]
    fn a_states_word_is_always_a_json_string() {
        for state in every_variant() {
            let written = serde_json::to_value(resource_in(state.clone())).expect("written");
            assert_eq!(
                written["state"],
                serde_json::Value::String(state.word().to_owned()),
                "{written}"
            );
            let kind = written
                .get("state_kind")
                .and_then(serde_json::Value::as_str);
            match state {
                MachineState::Stopped | MachineState::Running => assert_eq!(kind, None),
                MachineState::Paused { .. } => assert_eq!(kind, Some("paused")),
                MachineState::Moving { .. } => assert_eq!(kind, Some("moving")),
                MachineState::Broken { .. } => assert_eq!(kind, Some("broken")),
            }
        }
    }

    /// A word with its kind reads as that variant. A kind this build does not know reads as
    /// a machine moving in its word, never as an error.
    #[test]
    fn a_states_kind_names_its_variant_and_an_unknown_kind_moves() {
        assert_eq!(
            read_state("suspended", Some("paused")),
            MachineState::Paused {
                native: "suspended".into()
            }
        );
        assert_eq!(
            read_state("dead", Some("broken")),
            MachineState::Broken {
                native: "dead".into()
            }
        );
        assert_eq!(
            read_state("removing", Some("moving")),
            MachineState::Moving {
                native: "removing".into()
            }
        );
        assert_eq!(
            read_state("frozen", Some("hibernating")),
            MachineState::Moving {
                native: "frozen".into()
            }
        );
    }
}
