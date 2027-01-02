//! The typed client of `sw-machined`'s private socket. It speaks HTTP/1 through the
//! [`UnixHttp`] the composition root hands the kind, sends the protocol header on every
//! request, reads `/v1/status` before it relies on the runtime, and refuses a runtime whose
//! protocol or capabilities it does not know. Every call is bounded by the caller's deadline
//! on the kind's clock, so a hung runtime ends a call with its outcome stated.

use std::future::Future;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sw_compute::{Clock, HttpRequest, HttpResponse, ProcessError, UnixHttp};

use crate::wire::{
    ApiError, ApplicationBaseHead, CaptureRequest, CaptureRestore, ChannelRequest, CloneRequest,
    DestroyRequest, GenerationClone, LaunchAttempt, LaunchPage, MachineCapture,
    MachineDestructionReceipt, Observations, PROTOCOL, PROTOCOL_HEADER, PublicationCloneRequest,
    RestoreRequest, RetireRequest, StartRequest, Status, StatusExt as _, StopReceipt, StopRequest,
};

/// The most body bytes one answer may carry. A launch history page is about 4 MB.
const ANSWER_LIMIT: usize = 32 << 20;

/// How long a read may take when the caller set no deadline.
const READ_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);

/// How long a start or stop may take when the caller set no deadline: the runtime's own
/// cold start bound, preparation and network setup included.
const WRITE_TIMEOUT: SignedDuration = SignedDuration::from_mins(10);

/// How long a clone may take when the caller set no deadline: the runtime prepares the
/// volumes and boots the copy twice to give it its own identity.
const CLONE_TIMEOUT: SignedDuration = SignedDuration::from_mins(30);

/// Why a call to the runtime did not answer with what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuntimeError {
    /// No answer arrived, so the request may or may not have reached the runtime.
    #[error("{what}: no answer from the runtime at {socket}: {source}")]
    Unanswered {
        what: &'static str,
        socket: String,
        #[source]
        source: ProcessError,
    },
    /// The deadline passed while the call waited.
    #[error("{what}: the deadline passed before the runtime answered")]
    Deadline { what: &'static str },
    /// The runtime answered with a refusal.
    #[error(
        "{what}: the runtime refused with {status} {code}: {message}{}",
        format_refusal_context(step.as_deref(), detail.as_deref())
    )]
    Refused {
        what: &'static str,
        status: u16,
        code: String,
        message: String,
        step: Option<String>,
        detail: Option<String>,
    },
    /// An answer this kind cannot read.
    #[error("{what}: the runtime's answer cannot be read: {detail}")]
    Unreadable { what: &'static str, detail: String },
    /// The runtime's records contradict each other, so no machine is named from them.
    #[error("the runtime's records disagree: {0}")]
    Inconsistent(#[from] crate::members::Inconsistent),
    /// A runtime this kind does not know.
    #[error(
        "the runtime speaks protocol {protocol} and lacks {missing:?}; this build needs protocol {PROTOCOL} with those capabilities"
    )]
    Unknown { protocol: u32, missing: Vec<String> },
}

impl RuntimeError {
    /// Whether the runtime may have acted on the request: it never answered.
    pub fn ambiguous(&self) -> bool {
        matches!(
            self,
            RuntimeError::Unanswered { .. } | RuntimeError::Deadline { .. }
        ) || matches!(self, RuntimeError::Refused { status, .. } if *status >= 500)
    }
}

/// Polls `future` until it answers or `deadline` passes on `clock`. The composition root's
/// HTTP client ends a hung request at its timeout and wakes the task; a manual clock is
/// read on every poll, so a test that moves it sees the deadline without a timer.
pub(crate) async fn bounded<T>(
    clock: &dyn Clock,
    deadline: Option<Timestamp>,
    what: &'static str,
    future: impl Future<Output = Result<T, RuntimeError>>,
) -> Result<T, RuntimeError> {
    let mut future = pin!(future);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(answer) = future.as_mut().poll(cx) {
            return Poll::Ready(answer);
        }
        if deadline.is_some_and(|d| clock.now() >= d) {
            return Poll::Ready(Err(RuntimeError::Deadline { what }));
        }
        Poll::Pending
    })
    .await
}

/// Percent-encodes a query value: a launch history cursor is base64url, so this is a guard.
fn query(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The client of one runtime socket.
#[derive(Clone)]
pub struct Runtime {
    http: Arc<dyn UnixHttp>,
    socket: PathBuf,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl Runtime {
    pub fn new(http: Arc<dyn UnixHttp>, socket: PathBuf, clock: Arc<dyn Clock>) -> Self {
        Self {
            http,
            socket,
            clock,
        }
    }

    pub(crate) fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    /// The time left before `deadline`, or `default` when there is none.
    fn timeout(&self, deadline: Option<Timestamp>, default: SignedDuration) -> SignedDuration {
        deadline.map_or(default, |d| {
            d.duration_since(self.clock.now())
                .clamp(SignedDuration::ZERO, default)
        })
    }

    async fn exchange<T: DeserializeOwned>(
        &self,
        what: &'static str,
        method: &str,
        path: String,
        body: Option<Vec<u8>>,
        deadline: Option<Timestamp>,
        default: SignedDuration,
    ) -> Result<T, RuntimeError> {
        let request = HttpRequest {
            socket: self.socket.clone(),
            method: method.to_owned(),
            path,
            headers: vec![(PROTOCOL_HEADER.to_owned(), PROTOCOL.to_string())],
            body,
            timeout: self.timeout(deadline, default),
            limit: ANSWER_LIMIT,
            transfer: sw_compute::Transfer::InMemory,
        };
        let answer = bounded(self.clock.as_ref(), deadline, what, async {
            self.http
                .request(request)
                .await
                .map_err(|source| RuntimeError::Unanswered {
                    what,
                    socket: self.socket.display().to_string(),
                    source,
                })
        })
        .await?;
        decode(what, &answer)
    }

    fn body(what: &'static str, value: &impl Serialize) -> Result<Vec<u8>, RuntimeError> {
        serde_json::to_vec(value).map_err(|e| RuntimeError::Unreadable {
            what,
            detail: e.to_string(),
        })
    }

    /// `GET /v1/status`.
    pub async fn status(&self, deadline: Option<Timestamp>) -> Result<Status, RuntimeError> {
        self.exchange(
            "status",
            "GET",
            "/v1/status".into(),
            None,
            deadline,
            READ_TIMEOUT,
        )
        .await
    }

    /// The status, refused unless the runtime speaks this kind's protocol and serves every
    /// capability it calls.
    pub async fn known(&self, deadline: Option<Timestamp>) -> Result<Status, RuntimeError> {
        let status = self.status(deadline).await?;
        let missing = status.missing();
        if status.protocol != PROTOCOL || !missing.is_empty() {
            return Err(RuntimeError::Unknown {
                protocol: status.protocol,
                missing: missing.into_iter().map(str::to_owned).collect(),
            });
        }
        Ok(status)
    }

    /// `GET /v1/observations`: every machine the runtime holds.
    pub async fn observations(
        &self,
        deadline: Option<Timestamp>,
    ) -> Result<Observations, RuntimeError> {
        self.exchange(
            "observations",
            "GET",
            "/v1/observations".into(),
            None,
            deadline,
            READ_TIMEOUT,
        )
        .await
    }

    /// `GET /v1/observations?machine=<id>`: observe one machine without sweeping every guest.
    pub async fn observation(
        &self,
        machine_id: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<crate::wire::Observation>, RuntimeError> {
        let observed: Observations = self
            .exchange(
                "observation",
                "GET",
                format!("/v1/observations?machine={}", query(machine_id)),
                None,
                deadline,
                READ_TIMEOUT,
            )
            .await?;
        Ok(observed.machines.into_iter().next())
    }

    /// `GET /v1/generation-clones`: the records of the machines cloned from disk
    /// generations under this process's user, finished or not.
    pub async fn generation_clones(
        &self,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<GenerationClone>, RuntimeError> {
        self.exchange(
            "generation clones",
            "GET",
            "/v1/generation-clones".into(),
            None,
            deadline,
            READ_TIMEOUT,
        )
        .await
    }

    /// The launch attempt made under `request_id`, read page by page from the launch
    /// history, with the history's position the first page was read at. A request ID is a
    /// digest of the Operation that made it, so it names one launch on the host.
    pub async fn launch(
        &self,
        request_id: &str,
        deadline: Option<Timestamp>,
    ) -> Result<(Option<LaunchAttempt>, i64), RuntimeError> {
        let mut cursor = String::new();
        let mut through = None;
        loop {
            let page: LaunchPage = self
                .exchange(
                    "launch history",
                    "GET",
                    format!("/v1/launches/page?cursor={}", query(&cursor)),
                    None,
                    deadline,
                    READ_TIMEOUT,
                )
                .await?;
            let first = *through.get_or_insert(page.through);
            if let Some(found) = page
                .attempts
                .into_iter()
                .find(|a| a.request_id == request_id)
            {
                return Ok((Some(found), first));
            }
            match page.next {
                Some(next) if !next.is_empty() && next != cursor => cursor = next,
                _ => return Ok((None, first)),
            }
        }
    }

    /// `POST /v1/machines/{id}/start` under `request_id`. The runtime answers the same
    /// launch for the same request, and the live launch for a machine already running.
    pub async fn start(
        &self,
        machine: &str,
        request_id: &str,
        deadline: Option<Timestamp>,
    ) -> Result<LaunchAttempt, RuntimeError> {
        let body = Self::body(
            "start",
            &StartRequest {
                request_id: request_id.to_owned(),
            },
        )?;
        self.exchange(
            "start",
            "POST",
            format!("/v1/machines/{machine}/start"),
            Some(body),
            deadline,
            WRITE_TIMEOUT,
        )
        .await
    }

    /// `GET /v1/captures`: every capture this process's user made, retired ones included.
    pub async fn captures(
        &self,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<MachineCapture>, RuntimeError> {
        self.exchange(
            "captures",
            "GET",
            "/v1/captures".into(),
            None,
            deadline,
            READ_TIMEOUT,
        )
        .await
    }

    /// `GET /v1/capture-restores`: every restore in place this process's user asked for.
    pub async fn capture_restores(
        &self,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<CaptureRestore>, RuntimeError> {
        self.exchange(
            "capture restores",
            "GET",
            "/v1/capture-restores".into(),
            None,
            deadline,
            READ_TIMEOUT,
        )
        .await
    }

    /// `POST /v1/machines/{id}/captures`: a capture of the stopped machine under
    /// `request_id`, the same capture for the same request.
    pub async fn capture(
        &self,
        machine: &str,
        request: &CaptureRequest,
        deadline: Option<Timestamp>,
    ) -> Result<MachineCapture, RuntimeError> {
        let body = Self::body("capture", request)?;
        self.exchange(
            "capture",
            "POST",
            format!("/v1/machines/{machine}/captures"),
            Some(body),
            deadline,
            WRITE_TIMEOUT,
        )
        .await
    }

    /// `POST /v1/captures/{id}/restores`: the stopped machine put back to its capture.
    pub async fn restore(
        &self,
        capture: &str,
        request: &RestoreRequest,
        deadline: Option<Timestamp>,
    ) -> Result<CaptureRestore, RuntimeError> {
        let body = Self::body("restore", request)?;
        self.exchange(
            "restore",
            "POST",
            format!("/v1/captures/{capture}/restores"),
            Some(body),
            deadline,
            WRITE_TIMEOUT,
        )
        .await
    }

    /// `POST /v1/captures/{id}/retirement`: the capture's snapshots removed.
    pub async fn retire(
        &self,
        capture: &str,
        request: &RetireRequest,
        deadline: Option<Timestamp>,
    ) -> Result<MachineCapture, RuntimeError> {
        let body = Self::body("retire", request)?;
        self.exchange(
            "retire",
            "POST",
            format!("/v1/captures/{capture}/retirement"),
            Some(body),
            deadline,
            WRITE_TIMEOUT,
        )
        .await
    }

    /// `POST /v1/generation-clones`: a new machine from a capture's generation, made, given
    /// its own identity and stopped. The runtime answers the same clone for the same request.
    pub async fn clone_generation(
        &self,
        request: &CloneRequest,
        deadline: Option<Timestamp>,
    ) -> Result<GenerationClone, RuntimeError> {
        let body = Self::body("clone", request)?;
        self.exchange(
            "clone",
            "POST",
            "/v1/generation-clones".into(),
            Some(body),
            deadline,
            CLONE_TIMEOUT,
        )
        .await
    }

    /// `PUT /v1/machines/{id}/broker-channel`: the host directory whose broker socket the
    /// machine's guest reaches over vsock from its next start (F181).
    pub async fn bind_channel(
        &self,
        machine: &str,
        directory: &str,
        deadline: Option<Timestamp>,
    ) -> Result<serde_json::Value, RuntimeError> {
        let body = Self::body(
            "broker channel",
            &ChannelRequest {
                directory: directory.to_owned(),
            },
        )?;
        self.exchange(
            "broker channel",
            "PUT",
            format!("/v1/machines/{machine}/broker-channel"),
            Some(body),
            deadline,
            READ_TIMEOUT,
        )
        .await
    }

    /// `GET /v1/application-base`: the currently published application base, if any.
    pub async fn application_base(
        &self,
        deadline: Option<Timestamp>,
    ) -> Result<ApplicationBaseHead, RuntimeError> {
        self.exchange(
            "application base",
            "GET",
            "/v1/application-base".into(),
            None,
            deadline,
            READ_TIMEOUT,
        )
        .await
    }

    /// `POST /v1/application-bases/{id}/clones`: clones a published application base into a
    /// stopped machine with its own identity.
    pub async fn clone_publication(
        &self,
        request: &PublicationCloneRequest,
        deadline: Option<Timestamp>,
    ) -> Result<GenerationClone, RuntimeError> {
        let body = Self::body("clone application base", request)?;
        self.exchange(
            "clone application base",
            "POST",
            format!("/v1/application-bases/{}/clones", request.publication_id),
            Some(body),
            deadline,
            CLONE_TIMEOUT,
        )
        .await
    }

    /// `POST /v1/machines/{id}/destroy`: retires and cleans up a machine.
    pub async fn destroy(
        &self,
        machine: &str,
        request: &DestroyRequest,
        deadline: Option<Timestamp>,
    ) -> Result<MachineDestructionReceipt, RuntimeError> {
        let body = Self::body("destroy", request)?;
        self.exchange(
            "destroy",
            "POST",
            format!("/v1/machines/{machine}/destroy"),
            Some(body),
            deadline,
            WRITE_TIMEOUT,
        )
        .await
    }

    /// `POST /v1/machines/{id}/stop`: graceful guest shutdown when `force` is false, or
    /// immediate VMM unit stop when `force` is true (used only when deleting a machine).
    pub async fn stop(
        &self,
        machine: &str,
        force: bool,
        deadline: Option<Timestamp>,
    ) -> Result<StopReceipt, RuntimeError> {
        let body = Self::body("stop", &StopRequest { force })?;
        self.exchange(
            "stop",
            "POST",
            format!("/v1/machines/{machine}/stop"),
            Some(body),
            deadline,
            WRITE_TIMEOUT,
        )
        .await
    }
}

/// Formats optional `step` and `detail` context from `sw-machined`'s error JSON.
fn format_refusal_context(step: Option<&str>, detail: Option<&str>) -> String {
    let step = step.map(str::trim).filter(|s| !s.is_empty());
    let detail = detail.map(str::trim).filter(|s| !s.is_empty());
    match (step, detail) {
        (Some(step), Some(detail)) => format!(" ({step}: {detail})"),
        (Some(step), None) => format!(" ({step})"),
        (None, Some(detail)) => format!(" ({detail})"),
        (None, None) => String::new(),
    }
}

/// An answer as `T`, or the runtime's refusal.
fn decode<T: DeserializeOwned>(
    what: &'static str,
    answer: &HttpResponse,
) -> Result<T, RuntimeError> {
    if answer.status != 200 {
        let refusal: ApiError = serde_json::from_slice(&answer.body).unwrap_or_else(|_| ApiError {
            code: "unreadable".into(),
            message: String::from_utf8_lossy(&answer.body)
                .chars()
                .take(200)
                .collect(),
            step: None,
            detail: None,
        });
        return Err(RuntimeError::Refused {
            what,
            status: answer.status,
            code: refusal.code,
            message: refusal.message,
            step: refusal.step.filter(|s| !s.trim().is_empty()),
            detail: refusal.detail.filter(|s| !s.trim().is_empty()),
        });
    }
    serde_json::from_slice(&answer.body).map_err(|e| RuntimeError::Unreadable {
        what,
        detail: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_is_sent_as_it_is_and_anything_else_is_encoded() {
        assert_eq!(query("eyJhZnRlciI6IjNj-_"), "eyJhZnRlciI6IjNj-_");
        assert_eq!(query("a=b&c"), "a%3Db%26c");
        assert_eq!(query(""), "");
    }

    #[test]
    fn refusal_surfaces_step_and_detail_when_present() {
        let response = HttpResponse {
            status: 409,
            headers: Vec::new(),
            body: br#"{
                "code": "published-clone-incomplete",
                "message": "generation clone did not finish",
                "step": "first-boot",
                "detail": "insufficient uncommitted host RAM: 1024 MiB available, 4096 MiB requested"
            }"#
            .to_vec(),
        };
        let err = decode::<serde_json::Value>("clone application base", &response)
            .expect_err("non-200 must decode as Refused");
        assert_eq!(
            err,
            RuntimeError::Refused {
                what: "clone application base",
                status: 409,
                code: "published-clone-incomplete".into(),
                message: "generation clone did not finish".into(),
                step: Some("first-boot".into()),
                detail: Some(
                    "insufficient uncommitted host RAM: 1024 MiB available, 4096 MiB requested"
                        .into()
                ),
            }
        );
        assert_eq!(
            err.to_string(),
            "clone application base: the runtime refused with 409 published-clone-incomplete: generation clone did not finish (first-boot: insufficient uncommitted host RAM: 1024 MiB available, 4096 MiB requested)"
        );
    }

    #[test]
    fn refusal_without_step_or_detail_keeps_existing_format() {
        let response = HttpResponse {
            status: 404,
            headers: Vec::new(),
            body: br#"{"code": "machine-not-found", "message": "no such machine"}"#.to_vec(),
        };
        let err = decode::<serde_json::Value>("start", &response)
            .expect_err("non-200 must decode as Refused");
        assert_eq!(
            err,
            RuntimeError::Refused {
                what: "start",
                status: 404,
                code: "machine-not-found".into(),
                message: "no such machine".into(),
                step: None,
                detail: None,
            }
        );
        assert_eq!(
            err.to_string(),
            "start: the runtime refused with 404 machine-not-found: no such machine"
        );

        let only_detail = HttpResponse {
            status: 409,
            headers: Vec::new(),
            body: br#"{"code": "published-clone-incomplete", "message": "failed", "step": "", "detail": "host busy"}"#.to_vec(),
        };
        let err = decode::<serde_json::Value>("clone", &only_detail).expect_err("refusal");
        assert_eq!(
            err.to_string(),
            "clone: the runtime refused with 409 published-clone-incomplete: failed (host busy)"
        );

        let only_step = HttpResponse {
            status: 409,
            headers: Vec::new(),
            body: br#"{"code": "published-clone-incomplete", "message": "failed", "step": "first-boot"}"#.to_vec(),
        };
        let err = decode::<serde_json::Value>("clone", &only_step).expect_err("refusal");
        assert_eq!(
            err.to_string(),
            "clone: the runtime refused with 409 published-clone-incomplete: failed (first-boot)"
        );
    }
}
