//! The Docker provider kind (delivery.md, M6: the owner's decisions of 10 November 2026): a
//! typed client of the Docker Engine API on its Unix socket, reached only through the
//! [`UnixHttp`](sw_compute::UnixHttp) the composition root hands the kind. A machine is a
//! container. It is the third real kind and the first test of provider addition: its as-built
//! page is `docs/proposals/forge/core-platform/durability/docker-kind.md`.
//!
//! - **Its own objects only.** Every container and image the kind makes carries the
//!   instance's label, and it lists, starts, stops, captures and deletes nothing else
//!   ([`owner`]). Other people's containers on the same engine are invisible to it.
//! - **Recorded first.** Every type in [`wire`] decodes the exchanges recorded live from
//!   Docker Engine 29.9.2 (API 1.56) under `testdata/engine/`, and the kind negotiates within
//!   its supported API range (`1.44..=1.56`) while refusing engines outside it.
//! - **Reconcilable writes.** A create is fenced by its container's name and labelled with
//!   its attempt; a start and a stop converge on the container's state; a capture is a commit
//!   labelled with its attempt. Each lookup finds what its attempt made after a lost answer or
//!   a killed daemon.
//! - **The verbs, and nothing of any managed product.** [`Inventory`](sw_compute::Inventory),
//!   [`Allocator`](sw_compute::Allocator), [`Lifecycle`](sw_compute::Lifecycle),
//!   [`Captures`](sw_compute::Captures) and [`Executor`](sw_compute::Executor), with
//!   [`Ready`](sw_compute::Ready) beside them. The machines family composes a create, a
//!   restore and a delete from them, so the kind brings no lifecycle program.
//! - **Evidence only.** The kind's lookups rest on the engine's current state, not on a
//!   journal of requests. An exec asked again rests on this process's memory. No live gate has
//!   proven its chain.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod archive_api;
mod engine;
mod engine_error;
mod engine_transfer;
mod exec;
mod export;
mod fence;
mod file_transfer;
mod instance;
mod kind;
pub mod owner;
mod ready;
mod restore;
pub mod socket;
mod stage;
mod tar;
pub mod wire;

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use sw_compute::{
    Allocation, Constraints, Factory, HttpRequest, HttpResponse, HttpUpgrade, InstanceId,
    Isolation, Persistence, ProcessError, ProviderRefusal, Transfer, UnixHttp, Verb, reason,
};
use sw_kernel_types::EffectFuture;

pub use engine::{Engine, EngineError, Moved, Removed};
pub use export::{EXPORT, FORMAT, IMPORT};
pub use instance::{CHANNEL_TARGET, Docker, actions, generation, resource_id};
pub use owner::{AttemptLabels, Owner};
pub use ready::{STEP_ENGINE, STEP_IMAGE};
pub use socket::{
    SocketEnv, SocketError, SocketResolver, SocketSource, default_socket, parse_docker_host_unix,
    resolve_socket, resolve_socket_checked, resolve_socket_checked_with,
    resolve_socket_checked_with_probe, resolve_socket_with, socket_candidates,
};

/// The kind's name.
pub const KIND: &str = "docker";

/// Where the engine listens unless an instance's configuration says otherwise.
pub const DEFAULT_SOCKET: &str = "/var/run/docker.sock";

/// Seconds a stop waits after its TERM before the engine kills the container, unless the
/// configuration says otherwise: the engine's own default.
pub const DEFAULT_STOP_GRACE: u32 = 10;

/// An instance's configuration. Its JSON Schema is the manifest's.
#[derive(Debug, Clone, Deserialize, sw_sdk::schemars::JsonSchema)]
#[schemars(crate = "sw_sdk::schemars")]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    /// The engine's socket.
    #[serde(default)]
    pub socket: Option<PathBuf>,
    /// The image every machine is created from, pinned by digest: name@sha256:<digest>.
    pub image: String,
    /// The command a machine runs, the image's own when unset.
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// The prefix of every container name, forge-<instance>- when unset.
    #[serde(default)]
    pub prefix: Option<String>,
    /// The guests' architecture, when the instance narrows the kind's.
    #[serde(default)]
    pub arch: Option<String>,
    /// The most memory one machine may have.
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_memory_mib: Option<u32>,
    /// Seconds a stop waits before the engine kills the container.
    #[serde(default)]
    pub stop_grace_seconds: Option<u32>,
}

/// The verbs the kind serves: all eight.
pub const VERBS: [Verb; 8] = [
    Verb::Inventory,
    Verb::Allocate,
    Verb::Start,
    Verb::Stop,
    Verb::Run,
    Verb::Capture,
    Verb::Restore,
    Verb::Delete,
];

/// The destination the engine's socket is reached through.
pub(crate) const ENGINE: &str = "engine";

fn configuration_error(id: &InstanceId, problem: impl std::fmt::Display) -> ProviderRefusal {
    ProviderRefusal::new(
        reason::SW_PROVIDER_CONFIGURATION,
        format!("the {id} instance's configuration: {problem}"),
    )
}

/// The kind's constraints: a container per guest on a Linux engine, its disk kept across
/// stops, created by the kind, reaching networks through the host's routes.
pub fn constraints() -> Constraints {
    Constraints {
        architectures: vec!["amd64".into(), "arm64".into()],
        isolation: Isolation::Container,
        persistence: Persistence::Persistent,
        max_memory_mib: None,
        allocation: Allocation::Allocate,
        hosts: vec!["linux/amd64".into(), "linux/arm64".into()],
        // A machine's broker channel is a host directory bound into its container (D2).
        channel: true,
    }
}

/// The parts of an instance its configuration names.
struct Parsed {
    owner: Owner,
    configuration: Configuration,
    constraints: Constraints,
}

fn parse(id: &InstanceId, configuration: Configuration) -> Result<Parsed, ProviderRefusal> {
    if !configuration
        .image
        .split_once("@sha256:")
        .is_some_and(|(name, digest)| {
            !name.is_empty()
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Err(configuration_error(
            id,
            format!(
                "image {:?} is not pinned by digest, name@sha256:<64 hexadecimal digits>",
                configuration.image
            ),
        ));
    }
    let owner = Owner::new(id.as_str(), configuration.prefix.as_deref())
        .map_err(|e| configuration_error(id, e))?;
    let mut constraints = constraints();
    if let Some(arch) = &configuration.arch {
        if !constraints.architectures.contains(arch) {
            return Err(configuration_error(
                id,
                format!("arch {arch} is not one the kind runs"),
            ));
        }
        constraints.architectures = vec![arch.clone()];
    }
    constraints.max_memory_mib = configuration.max_memory_mib;
    Ok(Parsed {
        owner,
        configuration,
        constraints,
    })
}

/// The kind's bundle: the executable `sw-kind-docker` and the manifest it writes.
pub const BUNDLE: &str = "sw-kind-docker";

thread_local! {
    static PENDING_LAZY_SOURCE: RefCell<Option<SocketSource>> = const { RefCell::new(None) };
}

struct PendingSourceGuard;

impl Drop for PendingSourceGuard {
    fn drop(&mut self) {
        PENDING_LAZY_SOURCE.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

pub(crate) fn take_pending_lazy_source() -> Option<SocketSource> {
    PENDING_LAZY_SOURCE.with(|slot| slot.borrow_mut().take())
}

/// [`UnixHttp`] wrapper installed when instance configuration omits `socket`, overriding the
/// SDK's static default socket with lazily discovered sockets and re-probing after failures so
/// starting Docker after daemon boot automatically recovers.
#[derive(Debug)]
struct LazySocketHttp {
    inner: Arc<dyn UnixHttp>,
    source: SocketSource,
}

impl UnixHttp for LazySocketHttp {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        Box::pin(async move {
            let was_cached = self.source.cached_path().is_some();
            let socket = self.source.resolve().map_err(|err| ProcessError::Io {
                program: "docker-socket".into(),
                message: err.to_string(),
            })?;
            let retry_meta = (was_cached
                && request.method == "GET"
                && request.body.is_none()
                && matches!(request.transfer, Transfer::InMemory))
            .then(|| {
                (
                    request.method.clone(),
                    request.path.clone(),
                    request.headers.clone(),
                    request.timeout,
                    request.limit,
                )
            });
            let first_req = HttpRequest {
                socket: socket.clone(),
                ..request
            };
            match self.inner.request(first_req).await {
                Ok(resp) => {
                    self.source.record_working(&socket);
                    Ok(resp)
                }
                Err(err) => {
                    self.source.invalidate();
                    if let Some((method, path, headers, timeout, limit)) = retry_meta
                        && let Ok(next_socket) = self.source.resolve()
                        && next_socket != socket
                    {
                        let retry_req = HttpRequest {
                            socket: next_socket.clone(),
                            method,
                            path,
                            headers,
                            body: None,
                            timeout,
                            limit,
                            transfer: Transfer::InMemory,
                        };
                        if let Ok(resp) = self.inner.request(retry_req).await {
                            self.source.record_working(&next_socket);
                            return Ok(resp);
                        }
                    }
                    Err(err)
                }
            }
        })
    }

    fn upgrade(&self, request: HttpRequest) -> EffectFuture<'_, Result<HttpUpgrade, ProcessError>> {
        Box::pin(async move {
            let socket = self.source.resolve().map_err(|err| ProcessError::Io {
                program: "docker-socket".into(),
                message: err.to_string(),
            })?;
            let upgraded = self
                .inner
                .upgrade(HttpRequest {
                    socket: socket.clone(),
                    ..request
                })
                .await;
            match upgraded {
                Ok(stream) => {
                    self.source.record_working(&socket);
                    Ok(stream)
                }
                Err(err) => {
                    self.source.invalidate();
                    Err(err)
                }
            }
        })
    }
}

/// The kind's factory, through the SDK, with its exports.
///
/// When an instance's configuration omits `socket`, the instance initializes in a lazy-discovery
/// state without failing closed at startup or permanently freezing [`DEFAULT_SOCKET`]; readiness,
/// inventory, and operations lazily run [`resolve_socket_checked`]`(None)` and automatically
/// recover once Docker starts. An explicit `socket` in configuration is always honored verbatim.
pub fn factory() -> Result<Factory, sw_sdk::SdkError> {
    factory_with_socket_resolver(Arc::new(|| resolve_socket_checked(None)))
}

/// Like [`factory`], with an injected [`SocketResolver`] used when configuration omits `socket`.
pub fn factory_with_socket_resolver(resolver: SocketResolver) -> Result<Factory, sw_sdk::SdkError> {
    let mut factory = sw_sdk::factory_with_exports::<Docker>()?;
    let build = factory.build.clone();
    factory.build = Arc::new(move |factory, config, deps| {
        let mut instance = if config
            .configuration
            .as_object()
            .is_some_and(|obj| obj.get("socket").is_none_or(serde_json::Value::is_null))
        {
            let source = SocketSource::lazy(Arc::clone(&resolver));
            let mut wrapped_deps = deps.clone();
            if let Some(http) = deps.http.clone() {
                wrapped_deps.http = Some(Arc::new(LazySocketHttp {
                    inner: http,
                    source: source.clone(),
                }));
            }
            PENDING_LAZY_SOURCE.with(|slot| {
                *slot.borrow_mut() = Some(source);
            });
            let _guard = PendingSourceGuard;
            let mut built = build(factory, config, &wrapped_deps)?;
            if let Some(transfer) = build_native_transfer(
                config,
                &wrapped_deps,
                Some(SocketSource::lazy(Arc::clone(&resolver))),
            ) {
                built.file_transfer = Some(transfer);
            }
            built
        } else {
            let mut built = build(factory, config, deps)?;
            if let Some(transfer) = build_native_transfer(config, deps, None) {
                built.file_transfer = Some(transfer);
            }
            built
        };
        let _ = &mut instance;
        Ok(instance)
    });
    Ok(factory)
}

fn build_native_transfer(
    config: &sw_compute::InstanceConfig,
    deps: &sw_compute::Deps,
    lazy_source: Option<SocketSource>,
) -> Option<Arc<dyn sw_compute::FileTransfer>> {
    let raw_cfg: Configuration = serde_json::from_value(config.configuration.clone()).ok()?;
    let parsed = parse(&config.id, raw_cfg.clone()).ok()?;
    let http = deps.http.clone()?;
    let engine = match (raw_cfg.socket, lazy_source) {
        (Some(sock), _) => Engine::new(http, sock, deps.clock.clone()),
        (None, Some(src)) => Engine::new_with_source(http, src, true, deps.clock.clone()),
        (None, None) => {
            Engine::new_with_source(http, SocketSource::lazy_default(), true, deps.clock.clone())
        }
    };
    let docker = Docker {
        id: config.id.clone(),
        engine,
        owner: parsed.owner,
        image: parsed.configuration.image,
        command: parsed.configuration.command,
        stop_grace: parsed
            .configuration
            .stop_grace_seconds
            .unwrap_or(DEFAULT_STOP_GRACE),
        constraints: parsed.constraints,
        asked: std::sync::Mutex::default(),
    };
    Some(Arc::new(file_transfer::DockerFileTransfer::new(docker)))
}

/// What Cargo says of the kind's executable, as `sw_sdk::main!` reads it.
pub fn package() -> sw_sdk::Package {
    sw_sdk::Package {
        bundle: BUNDLE,
        version: env!("CARGO_PKG_VERSION"),
        authors: env!("CARGO_PKG_AUTHORS"),
    }
}
