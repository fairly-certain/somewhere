//! `sw-machined`'s private protocol as this kind reads it. The runtime has no schema
//! outside its Go structs and another team owns it (rust-r2.md, risk 6), so each type names
//! only the members the kind reads, every one of them present in the exchanges recorded live
//! under `testdata/runtime/`, and ignores the rest: the runtime adds members without moving
//! its protocol number. A member that changes type or meaning fails the fixture tests first.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// The protocol number this kind speaks, sent on every request and checked on `/v1/status`.
pub const PROTOCOL: u32 = 1;

/// The request header that carries it.
pub const PROTOCOL_HEADER: &str = "X-Sw-Runtime-Protocol";

/// The runtime capabilities this kind calls: observations and the generation clones'
/// records for inventory, the cold machine lifecycle for start and stop, and the paged
/// launch history for the reconcile read.
pub const NEEDED: &[&str] = &[
    "machine-observations",
    "complete-generation-clones",
    "cold-machine-lifecycle",
    "paged-launch-history",
];

/// The runtime capabilities the kind's captures call besides [`NEEDED`]: the capture owner
/// and generation retirement, which a capture's retire is (`docs/runtime/recovery/machine-captures.md`).
pub const CAPTURES: &[&str] = &["machine-captures", "disk-generation-retirement"];

/// The runtime capability whose host side reaches a machine's broker channel (F181).
pub const BROKER_CHANNELS: &str = "broker-channels";

/// `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Status {
    pub protocol: u32,
    pub registry_schema: u32,
    pub capabilities: Vec<String>,
    /// The registry's identity, written once with it (schema 72): an absence read by request
    /// ID holds while it is unchanged. Absent on an older runtime.
    #[serde(default)]
    pub registry_id: Option<String>,
}

impl Status {
    /// The capabilities this kind needs that the runtime does not serve.
    pub fn missing(&self) -> Vec<&'static str> {
        NEEDED
            .iter()
            .copied()
            .filter(|need| !self.capabilities.iter().any(|c| c == need))
            .collect()
    }

    /// The capture capabilities the runtime does not serve, with its registry identity
    /// when it does serve them all.
    pub fn captures(&self) -> Result<&str, Vec<&'static str>> {
        let missing: Vec<&'static str> = CAPTURES
            .iter()
            .copied()
            .filter(|need| !self.capabilities.iter().any(|c| c == need))
            .collect();
        match (&self.registry_id, missing.is_empty()) {
            (Some(id), true) => Ok(id),
            (None, true) => Err(vec!["registry_id"]),
            _ => Err(missing),
        }
    }

    /// Whether the runtime binds a machine's broker channel to its guest (F181).
    pub fn brokers(&self) -> bool {
        self.capabilities.iter().any(|c| c == BROKER_CHANNELS)
    }
}

/// A machine definition's spec.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MachineSpec {
    pub name: String,
    #[serde(default)]
    pub memory_mib: Option<u32>,
    #[serde(default)]
    pub cpus: Option<u32>,
    /// Empty for an ordinary machine; builders, verification clones and restores name theirs.
    #[serde(default)]
    pub purpose: String,
    /// The disk generation a verification clone verifies; absent on any other machine.
    #[serde(default)]
    pub generation_id: Option<String>,
}

/// The purpose a clone of a disk generation names, a ticket machine's included.
pub const GENERATION_CLONE: &str = "generation-clone";

/// A machine definition.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Machine {
    pub id: String,
    pub created_at: Timestamp,
    pub architecture: String,
    /// The user guest commands run as, whose home holds the stack and the Forge companion.
    #[serde(default)]
    pub guest_user: Option<String>,
    pub spec: MachineSpec,
}

/// A suspension or resume operation's progress, as an observation names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Progress {
    pub id: String,
    pub stage: String,
    pub updated_at: Timestamp,
}

/// One machine as `GET /v1/observations` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Observation {
    pub machine: Machine,
    pub state: String,
    pub desired: String,
    #[serde(default)]
    pub attempt_id: Option<String>,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub attempt_started_at: Option<Timestamp>,
    #[serde(default)]
    pub journal_updated_at: Option<Timestamp>,
    #[serde(default)]
    pub control_ready: bool,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub suspension: Option<Progress>,
    #[serde(default)]
    pub resume: Option<Progress>,
    /// Present once the machine is retired; such a machine is never listed.
    #[serde(default)]
    pub retirement: Option<serde_json::Value>,
    /// The newest restore in place of a capture, on a runtime with captures.
    #[serde(default)]
    pub capture_restore: Option<Progress>,
    /// The host directory whose socket the guest reaches, on a runtime with broker channels.
    #[serde(default)]
    pub broker_channel: Option<String>,
    /// The guest control agent version observed on the machine, when running and reporting.
    #[serde(default)]
    pub guest_version: Option<String>,
}

impl Observation {
    /// The newest instant the runtime recorded a change of this machine: its definition,
    /// its launch journal, a suspension or a resume. The runtime keeps no counter, and these
    /// instants only move forward, so their milliseconds are the resource Generation; a
    /// machine defined again under the same name is defined later and reads a later one.
    pub fn changed_at(&self) -> Timestamp {
        [
            Some(self.machine.created_at),
            self.attempt_started_at,
            self.journal_updated_at,
            self.suspension.as_ref().map(|s| s.updated_at),
            self.resume.as_ref().map(|r| r.updated_at),
            self.capture_restore.as_ref().map(|r| r.updated_at),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(self.machine.created_at)
    }
}

/// `GET /v1/observations`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Observations {
    pub started_at: Timestamp,
    pub completed_at: Timestamp,
    pub machines: Vec<Observation>,
}

/// Where a generation clone's creation stands. The runtime moves a clone forward through
/// these stages and keeps it at `ready` once it booted, took its identity and stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CloneStage {
    Preparing,
    IdentityPreparing,
    IdentityReboot,
    Activating,
    Stopping,
    Ready,
}

/// The source machine of a disk generation, as far as a clone's source names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SourceMachine {
    #[serde(default)]
    pub id: String,
    pub spec: SourceSpec,
}

/// The source machine's spec: the bootstrap image it was built on.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SourceSpec {
    #[serde(default)]
    pub image_sha256: String,
}

/// The disk generation a clone copied.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DiskGeneration {
    pub id: String,
    /// The seal the generation was captured under; absent on an imported seed.
    #[serde(default)]
    pub seal_id: Option<String>,
    pub machine: SourceMachine,
}

/// One record of `GET /v1/generation-clones`: a machine cloned from a disk generation. A
/// clone of a published application base names the publication and its candidate; a
/// verification clone names only its candidate, and a clone of an imported seed neither.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GenerationClone {
    pub id: String,
    pub stage: CloneStage,
    #[serde(default)]
    pub publication_id: Option<String>,
    #[serde(default)]
    pub candidate_id: Option<String>,
    pub source: DiskGeneration,
    pub machine: Machine,
    /// The request the clone was made under.
    #[serde(default)]
    pub request: Option<CloneEcho>,
    /// Present when a clone attempt failed and came to rest without reaching `ready`.
    #[serde(default)]
    pub error_code: Option<String>,
}

/// The request a generation clone records.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CloneEcho {
    pub request_id: String,
}

/// `POST /v1/generation-clones`'s body: a new machine from a capture's generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CloneRequest<'a> {
    pub request_id: &'a str,
    pub generation_id: &'a str,
    pub name: &'a str,
    pub cpus: u32,
    pub memory_mib: u32,
}

/// One capture as `GET /v1/captures` lists it: a named, sealed disk generation of one
/// stopped machine, never deleted. Written from the runtime's Go structs, not yet recorded live.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MachineCapture {
    pub id: String,
    pub request_id: String,
    pub name: String,
    pub machine_id: String,
    #[serde(default)]
    pub generation_id: Option<String>,
    /// `planned`, `ready`, `retiring` or `retired`.
    pub stage: String,
    #[serde(default)]
    pub retire_request_id: Option<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    pub updated_at: Timestamp,
}

/// One restore in place as `GET /v1/capture-restores` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CaptureRestore {
    pub id: String,
    pub request_id: String,
    pub capture_id: String,
    pub machine_id: String,
    /// `rolling-back` or `ready`.
    pub stage: String,
    pub updated_at: Timestamp,
}

/// `POST /v1/machines/{id}/captures`'s body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureRequest<'a> {
    pub request_id: &'a str,
    pub name: &'a str,
}

/// `POST /v1/captures/{id}/restores`'s body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestoreRequest<'a> {
    pub request_id: &'a str,
    pub machine_id: &'a str,
}

/// `POST /v1/captures/{id}/retirement`'s body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetireRequest<'a> {
    pub request_id: &'a str,
}

/// `PUT /v1/machines/{id}/broker-channel`'s body (F181).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelRequest<'a> {
    pub directory: &'a str,
}

impl GenerationClone {
    /// The publication the clone was made from, none unless the record names one.
    pub fn publication(&self) -> Option<&str> {
        self.publication_id.as_deref().filter(|p| !p.is_empty())
    }

    /// Whether the clone record is at rest (either `ready` or failed with an `error_code`)
    /// and will not advance on its own without a new clone request.
    pub fn is_settled(&self) -> bool {
        self.stage == CloneStage::Ready
            || self
                .error_code
                .as_deref()
                .is_some_and(|code| !code.is_empty())
    }
}

/// What the runtime saw of a launch's process.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct LaunchProcess {
    #[serde(default)]
    pub control_ready: bool,
    #[serde(default)]
    pub guest_boot_id: Option<String>,
}

/// One launch attempt: `POST /v1/machines/{id}/start` answers one, and the launch history
/// lists them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LaunchAttempt {
    pub id: String,
    pub machine_id: String,
    pub request_id: String,
    pub actor_uid: u32,
    pub stage: String,
    pub desired: String,
    #[serde(default)]
    pub process: LaunchProcess,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default)]
    pub error_code: Option<String>,
}

impl LaunchAttempt {
    /// Whether the guest booted under this attempt, whatever happened to it after.
    pub fn booted(&self) -> bool {
        self.process
            .guest_boot_id
            .as_deref()
            .is_some_and(|id| !id.is_empty())
    }
}

/// `GET /v1/launches/page`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LaunchPage {
    pub attempts: Vec<LaunchAttempt>,
    /// The history's position when the first page was read; the provider revision a
    /// reconcile read's absence names.
    pub through: i64,
    #[serde(default)]
    pub next: Option<String>,
}

/// `POST /v1/machines/{id}/start`'s body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StartRequest<'a> {
    pub request_id: &'a str,
}

/// `POST /v1/machines/{id}/stop`'s body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StopRequest {
    pub force: bool,
}

/// `POST /v1/machines/{id}/stop`'s answer: the launch it stopped, none when the machine was
/// already stopped.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StopReceipt {
    pub machine_id: String,
    #[serde(default)]
    pub launch: Option<LaunchAttempt>,
}

/// Any refusal the runtime answers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub step: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

/// One published application base receipt from `GET /v1/application-base`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BasePublication {
    pub id: String,
}

/// `GET /v1/application-base`'s answer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApplicationBaseHead {
    #[serde(default)]
    pub publication: Option<BasePublication>,
}

/// `POST /v1/application-bases/{id}/clones`'s body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublicationCloneRequest<'a> {
    pub publication_id: &'a str,
    pub request_id: &'a str,
    pub name: &'a str,
    pub cpus: u32,
    pub memory_mib: u32,
}

/// `POST /v1/machines/{id}/destroy`'s body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DestroyRequest<'a> {
    pub request_id: &'a str,
    pub force: bool,
}

/// The machine retirement inside `MachineDestructionReceipt`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MachineRetirement {
    pub machine: Machine,
    pub request_id: String,
}

/// `POST /v1/machines/{id}/destroy`'s answer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MachineDestructionReceipt {
    pub retirement: MachineRetirement,
    #[serde(default)]
    pub force: bool,
}
