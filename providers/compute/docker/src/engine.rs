//! The typed client of the Docker Engine API on its Unix socket. It speaks HTTP/1 only through
//! the [`UnixHttp`] the composition root hands the kind and never runs the `docker` command.
//! [`Engine::known`] negotiates the API version within `1.44..=1.56` against the engine's
//! `[MinAPIVersion, ApiVersion]` range (preferring `/v1.56` when supported) and refuses engines
//! outside that range. Every call is bounded by the caller's deadline on the kind's clock, so a
//! hung engine ends a call with its outcome stated.

use std::future::Future;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::{Arc, PoisonError, RwLock};
use std::task::Poll;

use jiff::{SignedDuration, Timestamp};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sw_compute::{Clock, HttpRequest, HttpResponse, ProcessError, Transfer, UnixHttp};

use crate::socket::SocketSource;
use crate::wire::{
    API_VERSION, ContainerInspect, ContainerSummary, ErrorResponse, ExecInspect, IdResponse,
    ImageInspect, ImageSummary, Info, Labels, MIN_SUPPORTED_API_VERSION, Version,
};

/// The most body bytes one JSON answer may carry.
pub(crate) const ANSWER_LIMIT: usize = 32 << 20;

/// The most bytes an exec's output may carry: the client reads it whole. A capture never sits
/// in memory: the client streams it to and from a file.
pub(crate) const EXPORT_LIMIT: usize = 1 << 30;

/// How long a read may take when the caller set no deadline.
const READ_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);

/// How long a write may take when the caller set no deadline: a commit or a load of a large
/// container.
pub(crate) const WRITE_TIMEOUT: SignedDuration = SignedDuration::from_mins(10);

/// Why a call to the engine did not answer with what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineError {
    /// No answer arrived, so the request may or may not have reached the engine.
    #[error("{what}: no answer from the Docker engine at {socket}: {source}")]
    Unanswered {
        what: &'static str,
        socket: String,
        #[source]
        source: ProcessError,
    },
    /// The deadline passed while the call waited.
    #[error("{what}: the deadline passed before the Docker engine answered")]
    Deadline { what: &'static str },
    /// The engine answered with an error status.
    #[error("{what}: the Docker engine answered {status}: {message}")]
    Refused {
        what: &'static str,
        status: u16,
        message: String,
    },
    /// An answer this kind cannot read.
    #[error("{what}: the Docker engine's answer cannot be read: {detail}")]
    Unreadable { what: &'static str, detail: String },
    /// An engine whose API version range does not overlap this build's supported range.
    #[error(
        "the Docker engine {version} speaks API {api} (minimum {min_api}); this build supports API {MIN_SUPPORTED_API_VERSION}..={API_VERSION}, so it calls nothing on it"
    )]
    Unrecorded {
        version: String,
        api: String,
        min_api: String,
    },
}

impl EngineError {
    /// Whether the engine may have acted on the request: it never answered, or it failed
    /// inside.
    pub fn ambiguous(&self) -> bool {
        matches!(
            self,
            EngineError::Unanswered { .. } | EngineError::Deadline { .. }
        ) || matches!(self, EngineError::Refused { status, .. } if *status >= 500)
    }

    /// The engine's status, when it answered one.
    pub fn status(&self) -> Option<u16> {
        match self {
            EngineError::Refused { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// How a start or a stop was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moved {
    /// 204: the engine changed the container.
    Changed,
    /// 304: the container was already where it was asked to be.
    Already,
}

/// How a removal was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removed {
    /// 204 or 200: removed now.
    Now,
    /// 404: already gone.
    Gone,
}

/// Polls `future` until it answers or `deadline` passes on `clock`, as the Firecracker kind's
/// client does: the composition root's client ends a hung request at its own timeout, and a
/// manual clock is read on every poll.
pub(crate) async fn bounded<T>(
    clock: &dyn Clock,
    deadline: Option<Timestamp>,
    what: &'static str,
    future: impl Future<Output = Result<T, EngineError>>,
) -> Result<T, EngineError> {
    let mut future = pin!(future);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(answer) = future.as_mut().poll(cx) {
            return Poll::Ready(answer);
        }
        if deadline.is_some_and(|d| clock.now() >= d) {
            return Poll::Ready(Err(EngineError::Deadline { what }));
        }
        Poll::Pending
    })
    .await
}

/// Percent-encodes a query value.
pub(crate) fn query(value: &str) -> String {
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

/// The client of one engine socket.
#[derive(Clone)]
pub struct Engine {
    http: Arc<dyn UnixHttp>,
    source: SocketSource,
    /// True when the underlying `http` client already resolves and caches `source` per request.
    delegated_to_http: bool,
    clock: Arc<dyn Clock>,
    api_version: Arc<RwLock<String>>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("socket", &self.source)
            .field("api_version", &self.api_version())
            .finish_non_exhaustive()
    }
}

/// One request as the client sends it.
pub(crate) struct Call {
    pub(crate) what: &'static str,
    pub(crate) method: &'static str,
    pub(crate) path: String,
    pub(crate) body: Option<Vec<u8>>,
    pub(crate) default: SignedDuration,
    pub(crate) limit: usize,
    pub(crate) transfer: Transfer,
}

impl Engine {
    pub fn new(http: Arc<dyn UnixHttp>, socket: PathBuf, clock: Arc<dyn Clock>) -> Self {
        Self::new_with_source(http, SocketSource::explicit(socket), false, clock)
    }

    pub(crate) fn new_with_source(
        http: Arc<dyn UnixHttp>,
        source: SocketSource,
        delegated_to_http: bool,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            http,
            source,
            delegated_to_http,
            clock,
            api_version: Arc::new(RwLock::new(API_VERSION.to_owned())),
        }
    }

    /// The API version currently negotiated for versioned paths, defaulting to [`API_VERSION`].
    pub fn api_version(&self) -> String {
        self.api_version
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub(crate) fn socket(&self) -> PathBuf {
        self.source.current_path()
    }

    fn timeout(&self, deadline: Option<Timestamp>, default: SignedDuration) -> SignedDuration {
        deadline.map_or(default, |d| {
            d.duration_since(self.clock.now())
                .clamp(SignedDuration::ZERO, default)
        })
    }

    pub(crate) fn versioned(&self, path: &str) -> String {
        let api = self
            .api_version
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        format!("/v{api}{path}")
    }

    async fn send(
        &self,
        call: Call,
        deadline: Option<Timestamp>,
    ) -> Result<HttpResponse, EngineError> {
        let what = call.what;
        let socket = if self.delegated_to_http {
            self.source
                .cached_path()
                .unwrap_or_else(|| PathBuf::from(crate::DEFAULT_SOCKET))
        } else {
            self.source
                .resolve()
                .map_err(|err| EngineError::Unanswered {
                    what,
                    socket: self.source.current_display(),
                    source: ProcessError::Io {
                        program: "docker-socket".into(),
                        message: err.to_string(),
                    },
                })?
        };
        let request = HttpRequest {
            socket: socket.clone(),
            method: call.method.to_owned(),
            path: call.path,
            headers: Vec::new(),
            body: call.body,
            timeout: self.timeout(deadline, call.default),
            limit: call.limit,
            transfer: call.transfer,
        };
        let result = bounded(self.clock.as_ref(), deadline, what, async {
            self.http.request(request).await.map_err(|source| {
                let socket_label = if self.delegated_to_http {
                    match &source {
                        ProcessError::Io { program, .. } => program.clone(),
                        _ => self.source.current_display(),
                    }
                } else {
                    socket.display().to_string()
                };
                EngineError::Unanswered {
                    what,
                    socket: socket_label,
                    source,
                }
            })
        })
        .await;
        if !self.delegated_to_http {
            match &result {
                Ok(_) => self.source.record_working(&socket),
                Err(_) => self.source.invalidate(),
            }
        }
        result
    }

    /// Sends `call` and answers its body when the status is one of `ok`.
    pub(crate) async fn exchange(
        &self,
        call: Call,
        ok: &[u16],
        deadline: Option<Timestamp>,
    ) -> Result<HttpResponse, EngineError> {
        let what = call.what;
        let answer = self.send(call, deadline).await?;
        if ok.contains(&answer.status) {
            Ok(answer)
        } else {
            Err(refusal(what, &answer))
        }
    }

    async fn json<T: DeserializeOwned>(
        &self,
        what: &'static str,
        path: String,
        deadline: Option<Timestamp>,
    ) -> Result<T, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what,
                    method: "GET",
                    path,
                    body: None,
                    default: READ_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: Transfer::InMemory,
                },
                &[200],
                deadline,
            )
            .await?;
        decode(what, &answer.body)
    }

    fn body(what: &'static str, value: &Value) -> Result<Vec<u8>, EngineError> {
        serde_json::to_vec(value).map_err(|e| EngineError::Unreadable {
            what,
            detail: e.to_string(),
        })
    }

    /// `GET /version`, unversioned, so any engine answers it.
    pub async fn version(&self, deadline: Option<Timestamp>) -> Result<Version, EngineError> {
        self.json("version", "/version".into(), deadline).await
    }

    /// The version, negotiated against this build's supported API range (`1.44..=1.56`).
    /// Refused unless the engine's `[MinAPIVersion, ApiVersion]` range overlaps it.
    pub async fn known(&self, deadline: Option<Timestamp>) -> Result<Version, EngineError> {
        let version = self.version(deadline).await?;
        let Some(negotiated) = version.negotiated_api() else {
            let min_api = if version.min_api_version.is_empty() {
                "unspecified".to_owned()
            } else {
                version.min_api_version
            };
            return Err(EngineError::Unrecorded {
                version: version.version,
                api: version.api_version,
                min_api,
            });
        };
        *self
            .api_version
            .write()
            .unwrap_or_else(PoisonError::into_inner) = negotiated;
        Ok(version)
    }

    /// `GET /info`.
    pub async fn info(&self, deadline: Option<Timestamp>) -> Result<Info, EngineError> {
        self.json("info", self.versioned("/info"), deadline).await
    }

    /// `GET /containers/json?all=true` with the label `filter`.
    pub async fn containers(
        &self,
        filter: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<ContainerSummary>, EngineError> {
        let path = self.versioned(&format!(
            "/containers/json?all=true&filters={}",
            query(filter)
        ));
        self.json("container list", path, deadline).await
    }

    /// `GET /containers/{id}/json`, none when the engine has no such container.
    pub async fn inspect(
        &self,
        id: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<ContainerInspect>, EngineError> {
        match self
            .json(
                "container inspect",
                self.versioned(&format!("/containers/{}/json", query(id))),
                deadline,
            )
            .await
        {
            Err(EngineError::Refused { status: 404, .. }) => Ok(None),
            other => other.map(Some),
        }
    }

    /// `POST /containers/create?name=...`. A 409 is a name another container holds.
    pub async fn create(
        &self,
        name: &str,
        body: &Value,
        deadline: Option<Timestamp>,
    ) -> Result<String, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what: "container create",
                    method: "POST",
                    path: self.versioned(&format!("/containers/create?name={}", query(name))),
                    body: Some(Self::body("container create", body)?),
                    default: WRITE_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: Transfer::InMemory,
                },
                &[201],
                deadline,
            )
            .await?;
        decode::<IdResponse>("container create", &answer.body).map(|r| r.id)
    }

    async fn moved(
        &self,
        what: &'static str,
        path: String,
        deadline: Option<Timestamp>,
    ) -> Result<Moved, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what,
                    method: "POST",
                    path,
                    body: None,
                    default: WRITE_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: Transfer::InMemory,
                },
                &[204, 304],
                deadline,
            )
            .await?;
        Ok(if answer.status == 304 {
            Moved::Already
        } else {
            Moved::Changed
        })
    }

    /// `POST /containers/{id}/start`.
    pub async fn start(&self, id: &str, deadline: Option<Timestamp>) -> Result<Moved, EngineError> {
        self.moved(
            "container start",
            self.versioned(&format!("/containers/{}/start", query(id))),
            deadline,
        )
        .await
    }

    /// `POST /containers/{id}/stop?t=...`: a TERM, then a KILL after `grace` seconds.
    pub async fn stop(
        &self,
        id: &str,
        grace: u32,
        deadline: Option<Timestamp>,
    ) -> Result<Moved, EngineError> {
        self.moved(
            "container stop",
            self.versioned(&format!("/containers/{}/stop?t={grace}", query(id))),
            deadline,
        )
        .await
    }

    /// `DELETE /containers/{id}?v=true`, killing a running one first with `force`.
    pub async fn remove(
        &self,
        id: &str,
        force: bool,
        deadline: Option<Timestamp>,
    ) -> Result<Removed, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what: "container remove",
                    method: "DELETE",
                    path: self
                        .versioned(&format!("/containers/{}?v=true&force={force}", query(id))),
                    body: None,
                    default: WRITE_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: Transfer::InMemory,
                },
                &[204, 404],
                deadline,
            )
            .await?;
        Ok(if answer.status == 404 {
            Removed::Gone
        } else {
            Removed::Now
        })
    }

    /// `POST /commit` of a stopped container into `repo:tag` with `labels`, not paused. The
    /// image keeps the container's own labels beside these.
    pub async fn commit(
        &self,
        id: &str,
        repo: &str,
        tag: &str,
        labels: &Labels,
        deadline: Option<Timestamp>,
    ) -> Result<String, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what: "commit",
                    method: "POST",
                    path: self.versioned(&format!(
                        "/commit?container={}&repo={}&tag={}&pause=false",
                        query(id),
                        query(repo),
                        query(tag)
                    )),
                    body: Some(Self::body("commit", &json!({ "Labels": labels }))?),
                    default: WRITE_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: Transfer::InMemory,
                },
                &[201],
                deadline,
            )
            .await?;
        decode::<IdResponse>("commit", &answer.body).map(|r| r.id)
    }

    /// `POST /volumes/create` of `name` with `labels`. The engine answers a volume that
    /// exists already as made, keeping its own labels.
    pub async fn create_volume(
        &self,
        name: &str,
        labels: &Labels,
        deadline: Option<Timestamp>,
    ) -> Result<(), EngineError> {
        self.exchange(
            Call {
                what: "volume create",
                method: "POST",
                path: self.versioned("/volumes/create"),
                body: Some(Self::body(
                    "volume create",
                    &json!({ "Name": name, "Labels": labels }),
                )?),
                default: WRITE_TIMEOUT,
                limit: ANSWER_LIMIT,
                transfer: Transfer::InMemory,
            },
            &[200, 201],
            deadline,
        )
        .await
        .map(|_| ())
    }

    /// `GET /volumes` with the label `filter`.
    pub async fn volumes(
        &self,
        filter: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<crate::wire::Volume>, EngineError> {
        let path = self.versioned(&format!("/volumes?filters={}", query(filter)));
        let list: crate::wire::VolumeList = self.json("volume list", path, deadline).await?;
        Ok(list.volumes.unwrap_or_default())
    }

    /// `DELETE /volumes/{name}`: gone already is removed.
    pub async fn remove_volume(
        &self,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<(), EngineError> {
        self.exchange(
            Call {
                what: "volume remove",
                method: "DELETE",
                path: self.versioned(&format!("/volumes/{}", query(name))),
                body: None,
                default: WRITE_TIMEOUT,
                limit: ANSWER_LIMIT,
                transfer: Transfer::InMemory,
            },
            &[204, 404],
            deadline,
        )
        .await
        .map(|_| ())
    }

    /// `GET /images/json` with the label `filter`.
    pub async fn images(
        &self,
        filter: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<ImageSummary>, EngineError> {
        let path = self.versioned(&format!("/images/json?filters={}", query(filter)));
        self.json("image list", path, deadline).await
    }

    /// `GET /images/{name}/json`, none when the engine has no such image.
    pub async fn image(
        &self,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<ImageInspect>, EngineError> {
        match self
            .json(
                "image inspect",
                self.versioned(&format!("/images/{name}/json")),
                deadline,
            )
            .await
        {
            Err(EngineError::Refused { status: 404, .. }) => Ok(None),
            other => other.map(Some),
        }
    }

    /// `DELETE /images/{id}`, never forced.
    pub async fn remove_image(
        &self,
        id: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Removed, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what: "image remove",
                    method: "DELETE",
                    path: self.versioned(&format!("/images/{id}")),
                    body: None,
                    default: WRITE_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: Transfer::InMemory,
                },
                &[200, 404],
                deadline,
            )
            .await?;
        Ok(if answer.status == 404 {
            Removed::Gone
        } else {
            Removed::Now
        })
    }

    /// `DELETE /images/{reference}?force=true`: the tag `reference` removed, and the image
    /// with it when no container uses it. An image a container uses stays, untagged, until
    /// the last such container goes: without force the engine refuses the removal of its
    /// last tag (recorded in `image-untag-in-use`). Gone already is removed.
    pub async fn untag(
        &self,
        reference: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Removed, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what: "image untag",
                    method: "DELETE",
                    path: self.versioned(&format!("/images/{reference}?force=true")),
                    body: None,
                    default: WRITE_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: Transfer::InMemory,
                },
                &[200, 404],
                deadline,
            )
            .await?;
        Ok(if answer.status == 404 {
            Removed::Gone
        } else {
            Removed::Now
        })
    }

    /// `POST /containers/{id}/rename?name=...`. A 409 is a name another container holds.
    pub async fn rename(
        &self,
        id: &str,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<(), EngineError> {
        self.exchange(
            Call {
                what: "container rename",
                method: "POST",
                path: self.versioned(&format!(
                    "/containers/{}/rename?name={}",
                    query(id),
                    query(name)
                )),
                body: None,
                default: WRITE_TIMEOUT,
                limit: ANSWER_LIMIT,
                transfer: Transfer::InMemory,
            },
            &[204],
            deadline,
        )
        .await
        .map(|_| ())
    }

    /// `GET /images/{reference}/get`: the image's tarball, with its tag, streamed by the
    /// client into the new file `into`, so it never sits in memory.
    pub async fn save(
        &self,
        reference: &str,
        into: &std::path::Path,
        deadline: Option<Timestamp>,
    ) -> Result<(), EngineError> {
        self.exchange(
            Call {
                what: "image save",
                method: "GET",
                path: self.versioned(&format!("/images/{reference}/get")),
                body: None,
                default: WRITE_TIMEOUT,
                limit: ANSWER_LIMIT,
                transfer: Transfer::Download(into.to_path_buf()),
            },
            &[200],
            deadline,
        )
        .await?;
        Ok(())
    }

    /// `POST /containers/{id}/exec` with the JSON `body`.
    pub async fn exec_create(
        &self,
        id: &str,
        body: &Value,
        deadline: Option<Timestamp>,
    ) -> Result<String, EngineError> {
        let answer = self
            .exchange(
                Call {
                    what: "exec create",
                    method: "POST",
                    path: self.versioned(&format!("/containers/{}/exec", query(id))),
                    body: Some(Self::body("exec create", body)?),
                    default: READ_TIMEOUT,
                    limit: ANSWER_LIMIT,
                    transfer: Transfer::InMemory,
                },
                &[201],
                deadline,
            )
            .await?;
        decode::<IdResponse>("exec create", &answer.body).map(|r| r.id)
    }

    /// `POST /exec/{id}/start`, attached: writes the multiplexed stream (or raw TTY bytes)
    /// until the command ends, then closes it.
    pub async fn exec_start(
        &self,
        exec: &str,
        tty: bool,
        timeout: SignedDuration,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<u8>, EngineError> {
        let body = Self::body("exec start", &json!({"Detach": false, "Tty": tty}))?;
        let answer = self
            .exchange(
                Call {
                    what: "exec start",
                    method: "POST",
                    path: self.versioned(&format!("/exec/{}/start", query(exec))),
                    body: Some(body),
                    default: timeout,
                    limit: EXPORT_LIMIT,
                    transfer: Transfer::InMemory,
                },
                &[200],
                deadline,
            )
            .await?;
        Ok(answer.body)
    }

    /// `GET /exec/{id}/json`.
    pub async fn exec_inspect(
        &self,
        exec: &str,
        deadline: Option<Timestamp>,
    ) -> Result<ExecInspect, EngineError> {
        self.json(
            "exec inspect",
            self.versioned(&format!("/exec/{}/json", query(exec))),
            deadline,
        )
        .await
    }
}

/// The engine's error answer as a refusal.
fn refusal(what: &'static str, answer: &HttpResponse) -> EngineError {
    let message = serde_json::from_slice::<ErrorResponse>(&answer.body)
        .map(|e| e.message)
        .unwrap_or_else(|_| {
            String::from_utf8_lossy(&answer.body)
                .chars()
                .take(200)
                .collect()
        });
    EngineError::Refused {
        what,
        status: answer.status,
        message,
    }
}

fn decode<T: DeserializeOwned>(what: &'static str, body: &[u8]) -> Result<T, EngineError> {
    serde_json::from_slice(body).map_err(|e| EngineError::Unreadable {
        what,
        detail: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filter_is_sent_encoded() {
        assert_eq!(
            query(r#"{"label":["a=b"]}"#),
            "%7B%22label%22%3A%5B%22a%3Db%22%5D%7D"
        );
        assert_eq!(query("forge-local-int-1"), "forge-local-int-1");
    }
}
