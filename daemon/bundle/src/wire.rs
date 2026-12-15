//! Protocol 2's provider methods and their typed parameters and answers
//! (provider-kinds-k2.md, "Methods"). A provider kind's five traits travel as plain
//! serialisable values: a write's context as [`WireOp`], a lookup's as [`WireLookup`], which
//! has no member for a deadline, an answer about an attempt as [`WireDisposition`], a failure
//! as [`crate::frame::Detail`] in the JSON-RPC error's data, and each exchange the process's
//! client asks the daemon to make as [`WireHttp`]. Bytes travel as base64 in parts of at most
//! [`PART`] raw bytes, so a part and its envelope fit a frame with room to spare.

use std::path::PathBuf;

use base64::Engine as _;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest as _;
use sw_compute::{
    Action, AllocationRequest, AttemptKey, CaptureRequest, HttpRequest, LookupContext,
    OperationContext, ProcessError, ProviderError, ProviderRefusal, RunRequest, TransitionRequest,
    Verb, reason,
};
use sw_kernel_types::{
    AbsenceBasis, Attempt, CapabilityName, DaemonIdentity, Disposition, Observation, OperationId,
    Reason, Receipt,
};

use crate::frame::{Detail, FAILED, RpcError};

/// The protocol a provider bundle speaks.
pub const PROTOCOL: i64 = 2;

/// The most raw bytes one part of a stream or a body carries: 1 MiB, 1,398,104 characters of
/// base64.
pub const PART: usize = 1 << 20;

/// The most bytes of a process's text a failure carries.
pub const MESSAGE_LIMIT: usize = 4 << 10;

/// The most bytes one exchange's answer may carry in memory.
pub const HTTP_LIMIT: u64 = 1 << 30;

pub use crate::host_wire::{
    HostCursorAckRequest, HostCursorAckResponse, HostCursorReadRequest, HostCursorReadResponse,
    HostInvokeRequest, HostInvokeResponse, HostViewRequest,
};
pub use crate::role_wire::{
    CodeBranchRequest, CodeBranchResponse, CodeChangesRequest, CodeChangesResponse,
    CodeLookupRequest, CodeLookupResponse, CodePipelinesRequest, CodePipelinesResponse,
    CodeProposeRequest, CodeProposeResponse, CodeResolveRequest, CodeResolveResponse,
    RegistryLookupRequest, RegistryLookupResponse, RegistryObserveRequest, RegistryObserveResponse,
    RegistryPublishRequest, RegistryPublishResponse, RegistryResolveRequest,
    RegistryResolveResponse, TicketLinkRequest, TicketLinkResponse, TicketLookupRequest,
    TicketLookupResponse, TicketReadRequest, TicketReadResponse, TicketResolveRequest,
    TicketResolveResponse, TicketSearchRequest, TicketSearchResponse, WireArtifactBytes,
    role_operation_id,
};

/// Protocol 2's methods: the daemon's requests, its two notifications, and the process's
/// notification and two requests.
pub mod method {
    pub use crate::host_wire::method::*;
    pub use crate::role_wire::method::*;

    pub const CONFIGURE: &str = "instance.configure";
    pub const INVENTORY: &str = "inventory.observe";
    pub const ALLOCATE: &str = "allocator.apply";
    pub const TRANSITION: &str = "lifecycle.transition";
    pub const ADOPT: &str = "lifecycle.adopt";
    pub const RUN: &str = "executor.run";
    pub const CAPTURE: &str = "captures.apply";
    pub const EXPORT: &str = "captures.export";
    pub const IMPORT: &str = "captures.import";
    pub const LOOKUP: &str = "lookup";
    pub const READY: &str = "ready.check";
    pub const ECONOMICS: &str = "economics.observe";
    pub const PREVIEW: &str = "preview.resolve";
    pub const STDIN: &str = "run.stdin";
    pub const CANCEL: &str = "cancel";
    pub const OUTPUT: &str = "run.output";
    pub const HTTP: &str = "deps.http";
    pub const HTTP_PART: &str = "deps.http.part";

    /// The seventeen methods protocol 2 adds to protocol 1's seven. `cancel` is protocol 1's,
    /// and names a call in protocol 2.
    pub const ADDED: [&str; 17] = [
        CONFIGURE, INVENTORY, ALLOCATE, TRANSITION, ADOPT, RUN, CAPTURE, EXPORT, IMPORT, LOOKUP,
        READY, ECONOMICS, PREVIEW, STDIN, OUTPUT, HTTP, HTTP_PART,
    ];
}

/// Bytes as base64 on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(text.as_bytes())
            .map(Bytes)
            .map_err(serde::de::Error::custom)
    }
}

/// A verb's name on the wire.
pub fn verb_name(verb: Verb) -> &'static str {
    match verb {
        Verb::Inventory => "inventory",
        Verb::Allocate => "allocate",
        Verb::Start => "start",
        Verb::Stop => "stop",
        Verb::Run => "run",
        Verb::Capture => "capture",
        Verb::Restore => "restore",
        Verb::Delete => "delete",
    }
}

/// The verb a name on the wire names.
pub fn verb_of(name: &str) -> Option<Verb> {
    [
        Verb::Inventory,
        Verb::Allocate,
        Verb::Start,
        Verb::Stop,
        Verb::Run,
        Verb::Capture,
        Verb::Restore,
        Verb::Delete,
    ]
    .into_iter()
    .find(|v| verb_name(*v) == name)
}

/// The daemon's clock as a request carries it: the instant it sent the request, and whether
/// it moves only when told, as a test's clock does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireClock {
    pub now: Timestamp,
    #[serde(default)]
    pub manual: bool,
}

/// Deterministic W3C-compatible trace correlation carried on provider RPC frames (`F186` /
/// Phase 1): `trace_id` is `SHA-256(operation_id)[0..16]` as 32 lowercase hex chars and
/// `span_id` is `SHA-256(operation_id)[0..8]` as 16 lowercase hex chars, matching
/// `forge-transport`'s OTLP export derivation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireTrace {
    pub operation_id: OperationId,
    pub trace_id: String,
    pub span_id: String,
}

/// Deterministic 16-byte (32 hex char) trace ID derived from `operation`.
pub fn trace_id(operation: OperationId) -> String {
    let digest = sha2::Sha256::digest(operation.to_string().as_bytes());
    let mut out = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Deterministic 8-byte (16 hex char) span ID derived from `operation`.
pub fn span_id(operation: OperationId) -> String {
    let digest = sha2::Sha256::digest(operation.to_string().as_bytes());
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

impl WireTrace {
    /// Builds the deterministic trace envelope for `operation_id`.
    pub fn for_operation(operation_id: OperationId) -> Self {
        Self {
            operation_id,
            trace_id: trace_id(operation_id),
            span_id: span_id(operation_id),
        }
    }
}

/// Extracts an `OperationId` from RPC `params` (`op.attempt.operation` or `at.attempt.operation`).
pub(crate) fn operation_in_params(params: &serde_json::Map<String, Value>) -> Option<OperationId> {
    for field in ["op", "at"] {
        if let Some(op) = params
            .get(field)
            .and_then(|v| v.pointer("/attempt/operation"))
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<OperationId>().ok())
        {
            return Some(op);
        }
    }
    None
}

/// Attaches the daemon clock and deterministic trace context (when an Operation ID is known)
/// onto outbound RPC `params`.
pub(crate) fn attach_call_meta(
    params: &mut serde_json::Map<String, Value>,
    clock: &dyn sw_compute::Clock,
    operation: Option<OperationId>,
) {
    params.insert(
        "clock".into(),
        serde_json::json!(WireClock {
            now: clock.now(),
            manual: clock.manual(),
        }),
    );
    if let Some(op) = operation.or_else(|| operation_in_params(params)) {
        params.insert(
            "trace".into(),
            serde_json::json!(WireTrace::for_operation(op)),
        );
    }
}

/// A write's context on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireOp {
    pub attempt: Attempt,
    pub key: AttemptKey,
    pub daemon: DaemonIdentity,
    pub capability: CapabilityName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<Timestamp>,
}

impl From<&OperationContext> for WireOp {
    fn from(op: &OperationContext) -> Self {
        Self {
            attempt: op.attempt,
            key: op.key.clone(),
            daemon: op.daemon.clone(),
            capability: op.capability.clone(),
            deadline: op.deadline,
        }
    }
}

impl WireOp {
    /// The context, refused when its key is not its attempt's: the process derives the key
    /// again and never takes the daemon's word for it.
    pub fn context(self) -> Result<OperationContext, ProviderError> {
        let op = OperationContext::new(self.attempt, self.daemon, self.capability, self.deadline);
        if op.key != self.key {
            return Err(protocol_error(format!(
                "the key {} is not the attempt's {}",
                self.key, op.key
            )));
        }
        Ok(op)
    }
}

/// A lookup's context on the wire. It has no member for a deadline, as a lookup has none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireLookup {
    pub attempt: Attempt,
    pub key: AttemptKey,
    pub daemon: DaemonIdentity,
    pub capability: CapabilityName,
}

impl From<&LookupContext> for WireLookup {
    fn from(at: &LookupContext) -> Self {
        Self {
            attempt: at.attempt,
            key: at.key.clone(),
            daemon: at.daemon.clone(),
            capability: at.capability.clone(),
        }
    }
}

impl WireLookup {
    /// The context, refused when its key is not its attempt's.
    pub fn context(self) -> Result<LookupContext, ProviderError> {
        let at = LookupContext::new(self.attempt, self.daemon, self.capability);
        if at.key != self.key {
            return Err(protocol_error(format!(
                "the key {} is not the attempt's {}",
                self.key, at.key
            )));
        }
        Ok(at)
    }
}

/// What a lookup asks about: the verb its write served and the request it took.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verb", content = "request", rename_all = "snake_case")]
pub enum Asked {
    Allocate(AllocationRequest),
    Delete(AllocationRequest),
    Start(TransitionRequest),
    Stop(TransitionRequest),
    Run(RunRequest),
    Capture(CaptureRequest),
    Restore(CaptureRequest),
    /// A capture's retirement (track D's), which reads as a capture write does.
    Retire(CaptureRequest),
}

impl Asked {
    pub fn allocation(request: &AllocationRequest) -> Self {
        match request {
            AllocationRequest::Create { .. } => Asked::Allocate(request.clone()),
            AllocationRequest::Delete { .. } => Asked::Delete(request.clone()),
        }
    }

    pub fn transition(request: &TransitionRequest) -> Self {
        match request.action {
            sw_compute::LifecycleAction::Start => Asked::Start(request.clone()),
            sw_compute::LifecycleAction::Stop => Asked::Stop(request.clone()),
        }
    }

    pub fn capture(request: &CaptureRequest) -> Self {
        match request {
            CaptureRequest::Capture { .. } => Asked::Capture(request.clone()),
            CaptureRequest::Restore { .. } => Asked::Restore(request.clone()),
            CaptureRequest::Retire { .. } => Asked::Retire(request.clone()),
        }
    }
}

/// An answer about an attempt as a process sends it. The daemon rebuilds the kernel's
/// [`Disposition`] from it, with its own instance ID as the provider and through
/// [`Disposition::absent`] and [`Disposition::absent_from_state`], so an absence with an
/// empty proof is still unknown. A completed lookup carries the kernel's receipt, as a kind's
/// lookup builds it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireDisposition {
    Completed {
        receipt: Receipt,
        observation: Value,
    },
    Pending {
        observation: Value,
        retry_ms: u64,
    },
    Absent {
        observation: Value,
        proof: String,
        basis: AbsenceBasis,
    },
    Unknown {
        observation: Value,
    },
}

impl From<Disposition> for WireDisposition {
    fn from(disposition: Disposition) -> Self {
        match disposition {
            Disposition::Completed {
                outcome,
                observation,
            } => WireDisposition::Completed {
                receipt: outcome,
                observation: observation.native,
            },
            Disposition::Pending { observation, retry } => WireDisposition::Pending {
                observation: observation.native,
                retry_ms: u64::try_from(retry.as_millis()).unwrap_or(0),
            },
            Disposition::Absent {
                observation,
                proof,
                basis,
            } => WireDisposition::Absent {
                observation: observation.native,
                proof: proof.as_str().to_owned(),
                basis,
            },
            Disposition::Unknown { observation } => WireDisposition::Unknown {
                observation: observation.native,
            },
        }
    }
}

impl WireDisposition {
    /// The kernel's disposition, answered for `instance` by the bundle Generation
    /// `generation`: the daemon's instance ID is the provider of every observation and
    /// receipt, and the Generation that answered sits beside the process's native answer.
    pub fn disposition(self, instance: &str, generation: &str) -> Disposition {
        let observed = |native: Value| Observation {
            provider: instance.to_owned(),
            native: serde_json::json!({"bundle": generation, "answer": native}),
        };
        match self {
            WireDisposition::Completed {
                mut receipt,
                observation,
            } => {
                receipt.provider = instance.to_owned();
                Disposition::Completed {
                    outcome: receipt,
                    observation: observed(observation),
                }
            }
            WireDisposition::Pending {
                observation,
                retry_ms,
            } => Disposition::Pending {
                observation: observed(observation),
                retry: SignedDuration::from_millis(i64::try_from(retry_ms).unwrap_or(i64::MAX)),
            },
            WireDisposition::Absent {
                observation,
                proof,
                basis: AbsenceBasis::AttemptRecord,
            } => Disposition::absent(observed(observation), proof),
            WireDisposition::Absent {
                observation,
                proof,
                basis: AbsenceBasis::ConvergingState,
            } => Disposition::absent_from_state(observed(observation), proof),
            WireDisposition::Unknown { observation } => Disposition::Unknown {
                observation: observed(observation),
            },
        }
    }
}

/// A command's standard input on the wire: inline up to [`PART`] bytes, or streamed before
/// the request in `run.stdin` parts under a token, with its size and digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WireStdin {
    Inline(Bytes),
    Streamed {
        stream: String,
        bytes: u64,
        sha256: String,
    },
}

/// One part of a command's output (`call` and `out`) or of its input (`stream`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    pub seq: u64,
    /// For output, `stdout` or `stderr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out: Option<String>,
    pub bytes: Bytes,
}

/// How a command answered on the wire, after its output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WireRan {
    Ran { exit: i32, truncated: bool },
    NotRunning { state: sw_compute::MachineState },
    Attach(sw_compute::TtyAttach),
}

/// Where an exchange's bodies come from and go, by transfer handle, never by path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WireTransfer {
    #[default]
    InMemory,
    Upload(String),
    Download(String),
    UploadRange {
        handle: String,
        offset: u64,
        len: u64,
    },
    DownloadBounded {
        handle: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<String>,
    },
}

/// One exchange the process asks the daemon to make.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireHttp {
    pub socket: PathBuf,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Bytes>,
    pub timeout_ms: i64,
    pub limit: u64,
    #[serde(default)]
    pub transfer: WireTransfer,
}

impl WireHttp {
    /// The wire form of `request`. A transfer's path is its handle, as the kind was given it.
    pub fn of(request: &HttpRequest) -> Self {
        let handle = |p: &PathBuf| p.display().to_string();
        Self {
            socket: request.socket.clone(),
            method: request.method.clone(),
            path: request.path.clone(),
            headers: request.headers.clone(),
            body: request.body.clone().map(Bytes),
            timeout_ms: i64::try_from(request.timeout.as_millis()).unwrap_or(i64::MAX),
            limit: u64::try_from(request.limit).unwrap_or(u64::MAX),
            transfer: match &request.transfer {
                sw_compute::Transfer::InMemory => WireTransfer::InMemory,
                sw_compute::Transfer::Upload(p) => WireTransfer::Upload(handle(p)),
                sw_compute::Transfer::Download(p) => WireTransfer::Download(handle(p)),
                sw_compute::Transfer::UploadRange { path, offset, len } => {
                    WireTransfer::UploadRange {
                        handle: handle(path),
                        offset: *offset,
                        len: *len,
                    }
                }
                sw_compute::Transfer::DownloadBounded {
                    path,
                    max_bytes,
                    expected_sha256,
                } => WireTransfer::DownloadBounded {
                    handle: handle(path),
                    max_bytes: *max_bytes,
                    expected_sha256: expected_sha256.clone(),
                },
            },
        }
    }

    pub fn timeout(&self) -> SignedDuration {
        SignedDuration::from_millis(self.timeout_ms)
    }
}

/// How the daemon answered an exchange: the engine's answer, its first part inline and a
/// handle for the rest of a longer body, or why no answer came.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WireHttpAnswer {
    Answered {
        status: u16,
        headers: Vec<(String, String)>,
        body: Bytes,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rest: Option<String>,
    },
    Unanswered(WireProcessError),
}

/// A [`ProcessError`] on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireProcessError {
    Spawn { program: String, message: String },
    Timeout { program: String, timeout_ms: i64 },
    Io { program: String, message: String },
}

impl From<&ProcessError> for WireProcessError {
    fn from(error: &ProcessError) -> Self {
        match error {
            ProcessError::Spawn { program, message } => WireProcessError::Spawn {
                program: program.clone(),
                message: message.clone(),
            },
            ProcessError::Timeout { program, timeout } => WireProcessError::Timeout {
                program: program.clone(),
                timeout_ms: i64::try_from(timeout.as_millis()).unwrap_or(i64::MAX),
            },
            ProcessError::Io { program, message } => WireProcessError::Io {
                program: program.clone(),
                message: message.clone(),
            },
        }
    }
}

impl From<WireProcessError> for ProcessError {
    fn from(error: WireProcessError) -> Self {
        match error {
            WireProcessError::Spawn { program, message } => {
                ProcessError::Spawn { program, message }
            }
            WireProcessError::Timeout {
                program,
                timeout_ms,
            } => ProcessError::Timeout {
                program,
                timeout: SignedDuration::from_millis(timeout_ms),
            },
            WireProcessError::Io { program, message } => ProcessError::Io { program, message },
        }
    }
}

/// One more part of a long body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WirePart {
    pub body: Bytes,
    pub last: bool,
}

/// The text a process sent, cut to [`MESSAGE_LIMIT`] bytes on a character boundary.
pub fn bounded(text: &str) -> String {
    if text.len() <= MESSAGE_LIMIT {
        return text.to_owned();
    }
    let at = (0..=MESSAGE_LIMIT)
        .rev()
        .find(|i| text.is_char_boundary(*i))
        .unwrap_or(0);
    format!("{}…", &text[..at])
}

/// The reason a failure of the protocol itself takes.
pub const PROTOCOL_REASON: Reason = Reason::new("SW_EXTENSION_PROTOCOL");

/// A failure of the protocol itself, which runs nothing.
pub fn protocol_error(message: impl Into<String>) -> ProviderError {
    ProviderError::Failed {
        reason: PROTOCOL_REASON,
        message: message.into(),
    }
}

/// A provider's failure as the process answers it.
pub fn failure(error: &ProviderError) -> RpcError {
    let detail = match error {
        ProviderError::Refused(refusal) => Detail {
            code: "refused".into(),
            reason: refusal.reason.to_string(),
            message: refusal.message.clone(),
            action: refusal.action.as_ref().map(|a| a.as_str().to_owned()),
            resource: refusal.resource.clone(),
            constraint: refusal.constraint.clone(),
            hint: None,
        },
        ProviderError::OutcomeUnknown { action, cause, .. } => Detail {
            code: "outcome_unknown".into(),
            reason: sw_kernel_types::reason::SW_OUTCOME_UNKNOWN.to_string(),
            message: cause.clone(),
            action: Some(action.as_str().to_owned()),
            ..Detail::default()
        },
        ProviderError::Failed { reason, message } => Detail {
            code: "failed".into(),
            reason: reason.to_string(),
            message: message.clone(),
            ..Detail::default()
        },
    };
    RpcError {
        code: FAILED,
        message: error.to_string(),
        data: Some(Box::new(detail)),
    }
}

/// The reason a process named, when it is one of the provider reasons, transfer reasons, or
/// the protocol's own; any other is read as `SW_PROVIDER_FAILED`, so a process cannot invent
/// reasons that reach agents.
fn provider_reason(named: &str) -> Reason {
    reason::ALL
        .iter()
        .chain(sw_compute::transfer::reason::ALL.iter())
        .chain([&PROTOCOL_REASON])
        .find(|r| r.as_str() == named)
        .cloned()
        .unwrap_or(reason::SW_PROVIDER_FAILED)
}

/// A provider failure the process answered, as the daemon reads it. An outcome unknown takes
/// its Operation from `operation`, the daemon's own context, never from the process; a
/// call with no Operation, a read or a lookup, reads one as a failure.
pub fn read_failure(
    error: &RpcError,
    operation: Option<OperationId>,
    action: &Action,
) -> ProviderError {
    let Some(detail) = &error.data else {
        return ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: bounded(&error.message),
        };
    };
    let named = detail
        .action
        .as_deref()
        .map_or_else(|| action.clone(), |a| Action::named(a.to_owned()));
    match (detail.code.as_str(), operation) {
        ("refused", _) => {
            let mut refusal =
                ProviderRefusal::new(provider_reason(&detail.reason), bounded(&detail.message))
                    .action(named);
            refusal.resource = detail.resource.as_deref().map(bounded);
            refusal.constraint = detail.constraint.as_deref().map(bounded);
            refusal.into()
        }
        ("outcome_unknown", Some(operation)) => ProviderError::OutcomeUnknown {
            action: named,
            operation,
            cause: bounded(&detail.message),
        },
        _ => ProviderError::Failed {
            reason: provider_reason(&detail.reason),
            message: bounded(&detail.message),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_verb_has_one_name() {
        for name in [
            "inventory",
            "allocate",
            "start",
            "stop",
            "run",
            "capture",
            "restore",
            "delete",
        ] {
            let verb = verb_of(name).expect("a verb");
            assert_eq!(verb_name(verb), name);
        }
        assert_eq!(verb_of("retire"), None);
        assert_eq!(method::ADDED.len(), 17);
    }

    #[test]
    fn an_empty_proof_is_read_as_unknown_and_the_daemon_names_the_provider() {
        let absent = WireDisposition::Absent {
            observation: serde_json::json!({"listed": false}),
            proof: " ".into(),
            basis: AbsenceBasis::AttemptRecord,
        };
        let read = absent.disposition("local", "sha256:g");
        let Disposition::Unknown { observation } = read else {
            panic!("an empty proof was taken: {read:?}");
        };
        assert_eq!(observation.provider, "local");
        assert_eq!(observation.native["bundle"], "sha256:g");
        let proved = WireDisposition::Absent {
            observation: Value::Null,
            proof: "listing at 7".into(),
            basis: AbsenceBasis::ConvergingState,
        }
        .disposition("local", "g");
        assert!(matches!(
            proved,
            Disposition::Absent {
                basis: AbsenceBasis::ConvergingState,
                ..
            }
        ));
    }

    #[test]
    fn an_invented_reason_is_read_as_a_providers_failure_and_text_is_bounded() {
        let error = RpcError {
            code: FAILED,
            message: "x".into(),
            data: Some(Box::new(Detail {
                code: "refused".into(),
                reason: "SW_KERNEL_TRUST_ME".into(),
                message: "y".repeat(10_000),
                ..Detail::default()
            })),
        };
        let read = read_failure(&error, None, &Action::CREATE);
        let refusal = read.refusal().expect("a refusal");
        assert_eq!(refusal.reason, reason::SW_PROVIDER_FAILED);
        assert!(refusal.message.len() <= MESSAGE_LIMIT + 3);
    }

    /// A process's rate-limit refusal reaches the daemon as itself, with what it concerns,
    /// so an agent reads that nothing ran and that the call may be retried.
    #[test]
    fn a_rate_limited_refusal_is_read_as_itself_and_is_retryable() {
        let error = RpcError {
            code: FAILED,
            message: "x".into(),
            data: Some(Box::new(Detail {
                code: "refused".into(),
                reason: "SW_PROVIDER_RATE_LIMITED".into(),
                message: "boat is at its limit of 8 commands in flight".into(),
                action: Some("exec".into()),
                resource: Some("boat/int-9".into()),
                ..Detail::default()
            })),
        };
        let read = read_failure(&error, None, &Action::CREATE);
        let refusal = read.refusal().expect("a refusal");
        assert_eq!(refusal.reason, reason::SW_PROVIDER_RATE_LIMITED);
        assert_eq!(refusal.action.as_ref().map(Action::as_str), Some("exec"));
        assert_eq!(refusal.resource.as_deref(), Some("boat/int-9"));
        assert!(read.retryable());
        // It answers back out the same way, for a daemon that relays it.
        let relayed = failure(&read).data.expect("a detail");
        assert_eq!(relayed.code, "refused");
        assert_eq!(relayed.reason, "SW_PROVIDER_RATE_LIMITED");
    }

    #[test]
    fn broker_body_limit_failure_round_trips_with_typed_reason() {
        let error = RpcError {
            code: FAILED,
            message: "exec: the answer's body exceeded the 4194304-byte limit".into(),
            data: Some(Box::new(Detail {
                code: "failed".into(),
                reason: "SW_BROKER_BODY_LIMIT".into(),
                message: "exec: the answer's body exceeded the 4194304-byte limit".into(),
                ..Detail::default()
            })),
        };
        let read = read_failure(&error, None, &Action::named("exec"));
        match &read {
            ProviderError::Failed { reason, message } => {
                assert_eq!(*reason, sw_compute::transfer::reason::SW_BROKER_BODY_LIMIT);
                assert!(message.contains("4194304-byte limit"));
            }
            other => panic!("expected ProviderError::Failed, got {other:?}"),
        }
        let relayed = failure(&read).data.expect("a detail");
        assert_eq!(relayed.code, "failed");
        assert_eq!(relayed.reason, "SW_BROKER_BODY_LIMIT");
    }

    #[test]
    fn bytes_travel_as_base64() {
        let text = serde_json::to_string(&Bytes(b"forge".to_vec())).expect("text");
        assert_eq!(text, "\"Zm9yZ2U=\"");
        let back: Bytes = serde_json::from_str(&text).expect("bytes");
        assert_eq!(back.0, b"forge");
    }

    #[test]
    fn wire_transfer_range_and_bounded_variants_round_trip() {
        let upload_range = WireTransfer::UploadRange {
            handle: "xfer-1".into(),
            offset: 4096,
            len: 524_288,
        };
        let text = serde_json::to_string(&upload_range).expect("serialize");
        let back: WireTransfer = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(back, upload_range);

        let download_bounded = WireTransfer::DownloadBounded {
            handle: "xfer-2".into(),
            max_bytes: Some(1_048_576),
            expected_sha256: Some("b".repeat(64)),
        };
        let text = serde_json::to_string(&download_bounded).expect("serialize");
        let back: WireTransfer = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(back, download_bounded);
    }
}
