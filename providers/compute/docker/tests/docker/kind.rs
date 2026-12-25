//! The docker kind against the Docker Engine API: first the exchanges recorded live from
//! Docker Engine 29.9.2 on 10 November 2026, decoded as the kind's wire types and replayed
//! through its client, then the instance over a fake engine that answers as the recordings
//! do, and the provider conformance suite over that fake engine with the fault layer.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use crate::common;

/// The seeded machine's attempt, far from the suite's own, which count up from one at the
/// same instant.
const SEED: u128 = 1 << 64;

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use common::{FakeEngine, Faulting, IMAGE, body, clock, now, recorded};
use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{
    Action, AllocationRequest, CaptureId, CaptureRequest, Captures, Deps, ExecChunk, Fault,
    FaultKind, Faults, GuestPath, HttpRequest, HttpResponse, Instance, InstanceConfig, InstanceId,
    InstanceRegistry, InventoryQuery, LifecycleAction, MachineState, ManualClock, OperationContext,
    ProcessError, ProviderError, ProviderKind, Resource, RestoreInto, RunReply, RunRequest, Spec,
    TransitionRequest, UnixHttp, reason,
};
use sw_conformance::{self as conformance, Harness, Line, Outcome};
use sw_kernel_types::{CapabilityName, Disposition, EffectFuture, OperationId, RestartCount};
use sw_provider_docker::wire::{
    ContainerInspect, ContainerStatus, ContainerSummary, ErrorResponse, ExecInspect, IdResponse,
    ImageInspect, ImageSummary, Info, StreamKind, Version, frames,
};
use sw_provider_docker::{Engine, EngineError, Owner, generation};

const PREFIX: &str = "forge-docker-test-";

fn decoded<T: serde::de::DeserializeOwned>(name: &str) -> T {
    serde_json::from_value(body(name)).unwrap_or_else(|e| panic!("{name} does not decode: {e}"))
}

fn status(name: &str) -> u64 {
    recorded(name)["response"]["status"].as_u64().unwrap_or(0)
}

#[test]
fn every_recorded_exchange_decodes_as_the_kinds_wire_types() {
    let version: Version = decoded("version");
    assert_eq!(
        (version.api_version.as_str(), version.version.as_str()),
        ("1.56", "29.9.2")
    );
    assert!(version.recorded());
    let info: Info = decoded("info");
    assert!(!info.id.is_empty() && info.system_time.parse::<jiff::Timestamp>().is_ok());

    let owner = Owner::new("recording", Some(PREFIX)).expect("an owner");
    let listed: Vec<ContainerSummary> = decoded("containers-ours");
    assert_eq!(listed.len(), 1);
    assert_eq!(
        owner.container_resource(
            &listed[0].labels,
            listed[0].names.iter().map(String::as_str)
        ),
        Some("rec".into())
    );
    let by_attempt: Vec<ContainerSummary> = decoded("containers-by-attempt");
    assert_eq!(
        by_attempt.len(),
        1,
        "the attempt's label finds its container"
    );
    let other: Vec<ContainerSummary> = decoded("containers-by-other-attempt");
    assert!(other.is_empty(), "two label filters are joined with and");

    let created: ContainerInspect = decoded("inspect-created");
    let running: ContainerInspect = decoded("inspect-running");
    let exited: ContainerInspect = decoded("inspect-exited");
    assert_eq!(created.state.status, ContainerStatus::Created);
    assert_eq!(created.state.started_at, "0001-01-01T00:00:00Z");
    assert_eq!(running.state.status, ContainerStatus::Running);
    assert_eq!(exited.state.status, ContainerStatus::Exited);
    assert_eq!(created.host_config.memory, 64 << 20);
    assert!(
        generation(&created) < generation(&running),
        "a start moves it"
    );
    assert!(
        generation(&running) < generation(&exited),
        "a stop moves it"
    );
    assert_eq!(
        owner.container_resource(&exited.config.labels, [exited.name.as_str()]),
        Some("rec".into())
    );

    let images: Vec<ImageSummary> = decoded("images-by-capture");
    assert_eq!(images.len(), 1);
    let (machine, key) = owner.capture_of(&images[0].labels).expect("our capture");
    assert_eq!(
        (machine.as_str(), key.as_str()),
        ("rec", "0123456789abcdef0123456789abcdef")
    );
    assert_eq!(
        images[0]
            .labels
            .get("dev.fairlycertain.somewhere.attempt")
            .map(String::as_str),
        Some("0123456789abcdef0123456789abcdef"),
        "a commit keeps the container's own labels"
    );
    let image: ImageInspect = decoded("image-inspect");
    let commit: IdResponse = decoded("commit");
    assert_eq!(image.id, commit.id);
    let loaded: Vec<ImageSummary> = decoded("images-after-load");
    assert_eq!(
        (loaded[0].id.as_str(), loaded[0].labels.clone()),
        (image.id.as_str(), images[0].labels.clone()),
        "a saved capture loads back under its ID with its labels"
    );
    assert!(
        recorded("image-load")["request"]["headers"]["Content-Type"] == "application/json",
        "the engine loads a tarball sent as forged's client labels every body"
    );
    assert_eq!(
        body("image-load")["stream"],
        "Loaded image: forge-docker-test-rec:capture-0123456789abcdef\n"
    );

    let stream = recorded("exec-start")["response"]["body_base64"]
        .as_str()
        .map(decode_base64)
        .expect("a stream");
    assert_eq!(
        frames(&stream).expect("frames"),
        [
            (StreamKind::Stdout, b"out\n".to_vec()),
            (StreamKind::Stderr, b"err\n".to_vec())
        ]
    );
    let exec: ExecInspect = decoded("exec-inspect");
    assert_eq!((exec.running, exec.exit_code), (false, Some(3)));

    for (name, code) in [
        ("create-conflict", 409),
        ("inspect-missing", 404),
        ("create-missing-image", 404),
        ("version-too-new", 400),
        ("delete-running", 409),
        ("delete-again", 404),
        ("image-inspect-missing", 404),
    ] {
        assert_eq!(status(name), code, "{name}");
        let error: ErrorResponse = decoded(name);
        assert!(!error.message.is_empty(), "{name}");
    }
    for (name, code) in [
        ("create", 201),
        ("start", 204),
        ("start-again", 304),
        ("stop", 204),
        ("stop-again", 304),
        ("delete", 204),
    ] {
        assert_eq!(status(name), code, "{name}");
    }
}

fn decode_base64(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut bits = 0u32;
    let mut count = 0;
    for c in text.bytes().filter(|c| *c != b'=') {
        let value = ALPHABET.iter().position(|a| *a == c).expect("base64") as u32;
        bits = (bits << 6) | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    out
}

/// Answers each request with the recorded exchange for its method and path.
#[derive(Debug)]
struct Replay {
    by_route: BTreeMap<(String, String), Value>,
}

impl Replay {
    fn of(names: &[&str]) -> Arc<Self> {
        let by_route = names
            .iter()
            .map(|name| {
                let exchange = recorded(name);
                let request = &exchange["request"];
                (
                    (
                        request["method"].as_str().unwrap_or_default().to_owned(),
                        request["path"].as_str().unwrap_or_default().to_owned(),
                    ),
                    exchange["response"].clone(),
                )
            })
            .collect();
        Arc::new(Self { by_route })
    }
}

impl UnixHttp for Replay {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let answer = self
            .by_route
            .get(&(request.method.clone(), request.path.clone()))
            .map(|response| HttpResponse {
                status: u16::try_from(response["status"].as_u64().unwrap_or(0)).unwrap_or(0),
                headers: Vec::new(),
                body: match &response["body"] {
                    Value::Null => Vec::new(),
                    other => other.to_string().into_bytes(),
                },
            })
            .ok_or_else(|| ProcessError::Io {
                program: "replay".into(),
                message: format!("nothing recorded for {} {}", request.method, request.path),
            });
        Box::pin(async move { answer })
    }
}

#[test]
fn the_client_sends_the_recorded_requests_and_reads_their_answers() {
    let replay = Replay::of(&[
        "version",
        "containers-ours",
        "containers-by-attempt",
        "inspect-missing",
        "create-conflict",
        "start-again",
        "images-by-capture",
        "delete-again",
    ]);
    let engine = Engine::new(replay, "/var/run/docker.sock".into(), clock());
    let owner = Owner::new("recording", Some(PREFIX)).expect("an owner");
    assert!(now(engine.known(None)).is_ok());
    assert_eq!(
        now(engine.containers(&owner.filter(&[]), None))
            .expect("listed")
            .len(),
        1
    );
    let attempt = [(
        "dev.fairlycertain.somewhere.attempt",
        "0123456789abcdef0123456789abcdef",
    )];
    assert_eq!(
        now(engine.containers(&owner.filter(&attempt), None))
            .expect("listed")
            .len(),
        1
    );
    assert_eq!(
        now(engine.inspect("forge-docker-test-rec-missing", None)).expect("an answer"),
        None
    );
    let capture = [(
        "dev.fairlycertain.somewhere.capture",
        "0123456789abcdef0123456789abcdef",
    )];
    assert_eq!(
        now(engine.images(&owner.filter(&capture), None))
            .expect("listed")
            .len(),
        1
    );
    let create = recorded("create-conflict")["request"].clone();
    let conflict =
        now(engine.create("forge-docker-test-rec", &create["body"], None)).expect_err("a conflict");
    assert!(
        matches!(&conflict, EngineError::Refused { status: 409, message, .. } if message.contains("already in use")),
        "{conflict:?}"
    );
    assert!(!conflict.ambiguous(), "a refusal is an answer");
    let id = body("create")["Id"].as_str().expect("an ID").to_owned();
    assert_eq!(
        now(engine.start(&id, None)),
        Ok(sw_provider_docker::Moved::Already)
    );
    let removed = Replay::of(&["delete-again"]);
    let path = recorded("delete-again")["request"]["path"].clone();
    assert_eq!(
        path,
        format!("/v1.56/containers/{id}?v=true&force=true"),
        "the kind removes as recorded"
    );
    let engine = Engine::new(removed, "/var/run/docker.sock".into(), clock());
    assert_eq!(
        now(engine.remove(&id, true, None)),
        Ok(sw_provider_docker::Removed::Gone)
    );
}

#[test]
fn an_engine_whose_api_version_is_outside_the_supported_range_is_refused_before_anything_runs() {
    let replay = Replay::of(&["version-too-new"]);
    let engine = Engine::new(replay, "/var/run/docker.sock".into(), clock());
    // The recorded refusal of an unknown version answers no /version read here.
    assert!(now(engine.known(None)).is_err());

    // Both an engine older than the 1.44 floor and an engine requiring a minimum above 1.56
    // must be refused cleanly before any write reaches it.
    for (api, min_api) in [("1.40", "1.24"), ("1.65", "1.60")] {
        let clock = clock();
        let fake = FakeEngine::new(clock.clone());
        *fake.api.lock().unwrap_or_else(PoisonError::into_inner) = api.into();
        *fake.min_api.lock().unwrap_or_else(PoisonError::into_inner) = min_api.into();
        let layer = Faulting::new(fake, PREFIX);
        let instance = instance(layer.clone(), clock.clone(), config());
        let refused = now(lifecycle(&instance).transition(&context(&clock, 1), start("m")))
            .expect_err("refused");
        assert_eq!(refused.reason(), reason::SW_PROVIDER_CONFIGURATION);
        let page = now(instance
            .inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default()))
        .expect("a page");
        assert!(!page.complete() && page.resources.is_empty());
        assert!(
            page.coverage[0]
                .detail
                .as_deref()
                .is_some_and(|d| d.contains(&format!("API {api}"))),
            "expected API {api} in {:?}",
            page.coverage[0].detail
        );
        let ready = instance.ready.as_ref().expect("a checklist");
        assert!(!now(ready.check("docker-engine")).expect("read").holds);
        assert!(layer.writes().is_empty(), "nothing was written");
    }
}

#[test]
fn api_version_negotiation_supports_1_44_through_1_57_and_beyond() {
    for (api, min_api, expected_prefix) in [
        ("1.56", "1.40", "/v1.56/"),
        // Docker Engine 29.10.1: API 1.57 with MinAPIVersion 1.44 -> uses /v1.56.
        ("1.57", "1.44", "/v1.56/"),
        // Ubuntu 24.04 stock Docker 27: API 1.47 with MinAPIVersion 1.24 -> negotiates /v1.47.
        ("1.47", "1.24", "/v1.47/"),
        // Numeric comparison: 1.100 > 1.56 (lexicographic string comparison would fail).
        ("1.100", "1.56", "/v1.56/"),
    ] {
        let clock = clock();
        let fake = FakeEngine::new(clock.clone());
        *fake.api.lock().unwrap_or_else(PoisonError::into_inner) = api.into();
        *fake.min_api.lock().unwrap_or_else(PoisonError::into_inner) = min_api.into();
        let layer = Faulting::new(fake.clone(), PREFIX);
        let instance = instance(layer.clone(), clock.clone(), config());

        // Checking docker-image before docker-engine must still negotiate down on 1.47.
        let ready = instance.ready.as_ref().expect("a checklist");
        assert!(
            now(ready.check("docker-image")).expect("read").holds,
            "{api}/{min_api}: docker-image"
        );
        assert!(
            now(ready.check("docker-engine")).expect("read").holds,
            "{api}/{min_api}: docker-engine"
        );

        let created = made(&clock, &instance, "m", 1);
        assert_eq!(created.state, MachineState::Running, "{api}/{min_api}");
        now(lifecycle(&instance)
            .transition(&context(&clock, 2), transition("m", LifecycleAction::Stop)))
        .expect("stopped");
        delete(&instance, &context(&clock, 3), "m").expect("deleted");

        let seen = layer.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let versioned: Vec<&str> = seen
            .iter()
            .map(|s| s.path.as_str())
            .filter(|p| *p != "/version")
            .collect();
        assert!(!versioned.is_empty(), "{api}/{min_api}: no versioned calls");
        for path in &versioned {
            assert!(
                path.starts_with(expected_prefix),
                "{api}/{min_api}: expected prefix {expected_prefix}, got {path}"
            );
        }
    }
}

#[test]
fn explicit_socket_in_configuration_is_honored_verbatim() {
    #[derive(Debug)]
    struct RecordingSocket {
        inner: Arc<dyn UnixHttp>,
        sockets: std::sync::Mutex<Vec<std::path::PathBuf>>,
    }
    impl UnixHttp for RecordingSocket {
        fn request(
            &self,
            request: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
            self.sockets
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request.socket.clone());
            self.inner.request(request)
        }
    }

    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let spy = Arc::new(RecordingSocket {
        inner: fake,
        sockets: std::sync::Mutex::new(Vec::new()),
    });
    let mut cfg = config();
    cfg["socket"] = json!("/explicit/custom/docker.sock");
    let instance = instance(spy.clone(), clock, cfg);
    let page = now(instance
        .inventory
        .as_ref()
        .expect("an inventory")
        .observe(InventoryQuery::default()))
    .expect("a page");
    assert!(page.complete());
    let sockets = spy.sockets.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(!sockets.is_empty());
    assert!(
        sockets
            .iter()
            .all(|s| s == std::path::Path::new("/explicit/custom/docker.sock")),
        "expected explicit socket verbatim, saw {sockets:?}"
    );
}

#[test]
fn omitted_socket_initializes_degraded_and_recovers_lazily_when_docker_starts() {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use sw_provider_docker::{DEFAULT_SOCKET, SocketError, factory_with_socket_resolver};

    #[derive(Debug)]
    struct GatedSocketHttp {
        inner: Arc<dyn UnixHttp>,
        live_socket: Mutex<Option<PathBuf>>,
        seen: Mutex<Vec<PathBuf>>,
    }

    impl UnixHttp for GatedSocketHttp {
        fn request(
            &self,
            request: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
            self.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request.socket.clone());
            let live = self
                .live_socket
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if live.as_deref() != Some(request.socket.as_path()) {
                let program = request.socket.display().to_string();
                return Box::pin(async move {
                    Err(ProcessError::Io {
                        program,
                        message: "connect: No such file or directory".into(),
                    })
                });
            }
            self.inner.request(request)
        }
    }

    // 1. Stopped at boot with a rejected /var/run/docker.sock (NoUsableSocket):
    //    instance initialization MUST succeed in a degraded state rather than failing closed at
    //    daemon startup, and recover automatically when Docker starts on another socket later.
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let orbstack = PathBuf::from("/home/alice/.orbstack/run/docker.sock");
    let http = Arc::new(GatedSocketHttp {
        inner: fake,
        live_socket: Mutex::new(None),
        seen: Mutex::new(Vec::new()),
    });
    let resolved_state: Arc<Mutex<Result<PathBuf, SocketError>>> =
        Arc::new(Mutex::new(Err(SocketError::NoUsableSocket {
            rejected: PathBuf::from(DEFAULT_SOCKET),
        })));
    let resolver_state = Arc::clone(&resolved_state);
    let factory = factory_with_socket_resolver(Arc::new(move || {
        resolver_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }))
    .expect("factory");
    let mut reg = InstanceRegistry::new();
    reg.register(factory).expect("registered");
    let inst = reg
        .configure(
            &InstanceConfig {
                id: InstanceId::new("docker-lazy").expect("id"),
                kind: ProviderKind::new("docker").expect("kind"),
                configuration: config(),
            },
            &Deps {
                clock: clock.clone(),
                process: None,
                http: Some(http.clone()),
                secrets: None,
            },
        )
        .expect("omitted socket must not fail closed at daemon startup")
        .clone();

    let ready = inst.ready.as_ref().expect("ready");
    let inventory = inst.inventory.as_ref().expect("inventory");

    // While Docker is down, readiness reports holds=false and inventory reports unavailable.
    let check_down = now(ready.check("docker-engine")).expect("readiness check");
    assert!(!check_down.holds, "{check_down:?}");
    assert!(
        check_down.detail.contains("no usable Docker socket"),
        "{check_down:?}"
    );
    let page_down = now(inventory.observe(InventoryQuery::default())).expect("inventory");
    assert!(!page_down.complete(), "{page_down:?}");

    // Docker starts on OrbStack: next readiness & inventory calls lazily re-discover and recover.
    *http
        .live_socket
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(orbstack.clone());
    *resolved_state
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Ok(orbstack.clone());

    let check_up = now(ready.check("docker-engine")).expect("readiness check");
    assert!(check_up.holds, "{check_up:?}");
    let page_up = now(inventory.observe(InventoryQuery::default())).expect("inventory");
    assert!(page_up.complete(), "{page_up:?}");
    assert!(
        http.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .all(|s| s == &orbstack),
        "expected recovered calls to use {orbstack:?}"
    );

    // 2. Stopped at boot when /var/run/docker.sock does not exist on disk (resolver falls back to
    //    DEFAULT_SOCKET): MUST NOT freeze /var/run/docker.sock when connection fails; when
    //    rootless Docker starts later, it must discover and switch to the rootless socket.
    let rootless = PathBuf::from("/run/user/1000/docker.sock");
    let http2 = Arc::new(GatedSocketHttp {
        inner: FakeEngine::new(clock.clone()),
        live_socket: Mutex::new(None),
        seen: Mutex::new(Vec::new()),
    });
    let state2: Arc<Mutex<Result<PathBuf, SocketError>>> =
        Arc::new(Mutex::new(Ok(PathBuf::from(DEFAULT_SOCKET))));
    let r2 = Arc::clone(&state2);
    let factory2 = factory_with_socket_resolver(Arc::new(move || {
        r2.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }))
    .expect("factory2");
    let mut reg2 = InstanceRegistry::new();
    reg2.register(factory2).expect("registered");
    let inst2 = reg2
        .configure(
            &InstanceConfig {
                id: InstanceId::new("docker-lazy-2").expect("id"),
                kind: ProviderKind::new("docker").expect("kind"),
                configuration: config(),
            },
            &Deps {
                clock: clock.clone(),
                process: None,
                http: Some(http2.clone()),
                secrets: None,
            },
        )
        .expect("configured")
        .clone();

    let ready2 = inst2.ready.as_ref().expect("ready");
    assert!(!now(ready2.check("docker-engine")).expect("down").holds);

    // Rootless Docker starts later.
    *http2
        .live_socket
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(rootless.clone());
    *state2.lock().unwrap_or_else(PoisonError::into_inner) = Ok(rootless.clone());

    let recovered = now(ready2.check("docker-engine")).expect("recovered");
    assert!(recovered.holds, "{recovered:?}");
    assert_eq!(
        http2
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last(),
        Some(&rootless)
    );
}

#[test]
fn omitted_socket_subprocess_factory_delegates_to_http_without_local_probe() {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use sw_provider_docker::{DEFAULT_SOCKET, Docker};

    #[derive(Debug)]
    struct RecordingHttp {
        inner: Arc<dyn UnixHttp>,
        seen: Mutex<Vec<PathBuf>>,
    }

    impl UnixHttp for RecordingHttp {
        fn request(
            &self,
            request: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
            self.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request.socket.clone());
            self.inner.request(request)
        }
    }

    // Exercise the exact factory path used by `sw-kind-docker` inside bwrap (no
    // `factory_with_socket_resolver` wrapper and `socket` omitted from configuration).
    let clock = clock();
    let http = Arc::new(RecordingHttp {
        inner: FakeEngine::new(clock.clone()),
        seen: Mutex::new(Vec::new()),
    });
    let mut reg = InstanceRegistry::new();
    reg.register(sw_sdk::factory_with_exports::<Docker>().expect("sdk factory"))
        .expect("registered");
    let inst = reg
        .configure(
            &InstanceConfig {
                id: InstanceId::new("docker-bwrap").expect("id"),
                kind: ProviderKind::new("docker").expect("kind"),
                configuration: config(),
            },
            &Deps {
                clock: clock.clone(),
                process: None,
                http: Some(http.clone()),
                secrets: None,
            },
        )
        .expect("configured without explicit socket")
        .clone();

    let ready = inst.ready.as_ref().expect("ready");
    let inventory = inst.inventory.as_ref().expect("inventory");

    let check = now(ready.check("docker-engine")).expect("readiness check");
    assert!(check.holds, "{check:?}");
    let page = now(inventory.observe(InventoryQuery::default())).expect("inventory");
    assert!(page.complete(), "{page:?}");
    let seen = http.seen.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(!seen.is_empty());
    assert!(
        seen.iter().all(|s| s == &PathBuf::from(DEFAULT_SOCKET)),
        "expected subprocess bundle to pass DEFAULT_SOCKET to host UnixHttp: {seen:?}"
    );
}

pub(crate) fn config() -> Value {
    json!({
        "image": IMAGE,
        "prefix": PREFIX,
        "command": ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"],
        "max_memory_mib": 4096,
        "stop_grace_seconds": 5,
    })
}

fn registry() -> InstanceRegistry {
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_docker::factory().expect("the factory"))
        .expect("registered");
    registry
}

fn deps(http: Arc<dyn UnixHttp>, clock: Arc<ManualClock>) -> Deps {
    Deps {
        clock,
        process: None,
        http: Some(http),
        secrets: None,
    }
}

fn instance_config(configuration: Value) -> InstanceConfig {
    InstanceConfig {
        id: InstanceId::new("docker-test").expect("an ID"),
        kind: ProviderKind::new("docker").expect("a kind"),
        configuration,
    }
}

pub(crate) fn instance(
    http: Arc<dyn UnixHttp>,
    clock: Arc<ManualClock>,
    configuration: Value,
) -> Instance {
    registry()
        .configure(&instance_config(configuration), &deps(http, clock))
        .expect("configured")
        .clone()
}

fn lifecycle(instance: &Instance) -> Arc<dyn sw_compute::Lifecycle> {
    instance.lifecycle.clone().expect("a lifecycle")
}

pub(crate) fn context(clock: &ManualClock, seed: u128) -> OperationContext {
    as_daemon(
        clock,
        seed,
        sw_kernel_types::DaemonIdentity::alone(daemon(1)),
    )
}

/// A daemon identity by its number.
fn daemon(n: u128) -> sw_kernel_types::DaemonId {
    sw_kernel_types::DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, n)
}

/// An attempt of the daemon `identity`.
fn as_daemon(
    clock: &ManualClock,
    seed: u128,
    identity: sw_kernel_types::DaemonIdentity,
) -> OperationContext {
    OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(sw_compute::Clock::now(clock), seed),
            RestartCount::ZERO,
            1,
        ),
        identity,
        CapabilityName::new("machine.create.v1").expect("a name"),
        None,
    )
}

fn start(name: &str) -> TransitionRequest {
    transition(name, LifecycleAction::Start)
}

pub(crate) fn transition(name: &str, action: LifecycleAction) -> TransitionRequest {
    TransitionRequest {
        resource: name.into(),
        action,
        generation: None,
        force: false,
    }
}

fn captures(instance: &Instance) -> Arc<dyn Captures> {
    instance.captures.clone().expect("the capture verbs")
}

fn capture(name: &str) -> CaptureRequest {
    CaptureRequest::Capture {
        resource: name.into(),
        generation: None,
    }
}

fn create(name: &str) -> AllocationRequest {
    AllocationRequest::Create {
        name: Some(name.into()),
        spec: Spec::default(),
        purpose: None,
        metadata: Default::default(),
        ttl_seconds: None,
        reap_action: None,
        lease_until: None,
    }
}

/// Makes `name` through the allocator under the attempt `op`, left stopped.
fn allocate(instance: &Instance, op: &OperationContext, name: &str) -> Resource {
    let allocator = instance.allocator.clone().expect("an allocator");
    now(allocator.apply(op, allocator.plan(create(name)).expect("a plan")))
        .expect("made")
        .resource
}

/// Makes `name` and starts it, as the machines family's create does with its machine stage
/// and its start, each under its own attempt from `seed`.
pub(crate) fn made(clock: &ManualClock, instance: &Instance, name: &str, seed: u128) -> Resource {
    allocate(instance, &context(clock, seed), name);
    now(lifecycle(instance).transition(&context(clock, seed + (1 << 32)), start(name)))
        .expect("started")
        .resource
}

/// Deletes `name` through the allocator, at the Generation the inventory lists, under `op`.
fn delete(
    instance: &Instance,
    op: &OperationContext,
    name: &str,
) -> Result<sw_compute::AllocationReceipt, ProviderError> {
    let listed = now(instance
        .inventory
        .as_ref()
        .expect("an inventory")
        .observe(InventoryQuery::default()))
    .expect("a page")
    .find(name)
    .cloned()
    .expect("listed");
    let allocator = instance.allocator.clone().expect("an allocator");
    let plan = allocator.plan(AllocationRequest::Delete {
        id: listed.id,
        generation: listed.generation,
    })?;
    now(allocator.apply(op, plan))
}

#[test]
fn a_configuration_the_kind_cannot_hold_is_refused() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let mut registry = registry();
    for configuration in [
        json!({"image": "busybox:latest"}),
        json!({"image": IMAGE, "prefix": "Forge"}),
        json!({"image": IMAGE, "arch": "riscv64"}),
        json!({"image": IMAGE, "colour": "red"}),
        json!({}),
    ] {
        assert!(
            registry
                .configure(
                    &instance_config(configuration.clone()),
                    &deps(fake.clone(), clock.clone())
                )
                .is_err(),
            "{configuration}"
        );
    }
    assert!(
        registry
            .configure(&instance_config(config()), &Deps::clock(clock))
            .is_err(),
        "the kind needs the HTTP client"
    );
}

/// The hard safety rule: other people's containers on the same engine, including one under
/// the instance's own name prefix without its label and one labelled for another instance,
/// are never listed, and every write naming one is refused before any call that could change
/// it, even when the engine ignores the label filter.
#[test]
fn a_container_the_instance_does_not_own_is_invisible_and_never_touched() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    *fake
        .ignore_filters
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = true;
    fake.foreign(
        "withcontext-postgres",
        json!({"com.docker.compose.project": "withcontext"}),
        "running",
    );
    fake.foreign("forge-docker-test-impostor", json!({}), "running");
    fake.foreign(
        "forge-docker-test-neighbour",
        json!({"dev.fairlycertain.somewhere.instance": "someone-else", "dev.fairlycertain.somewhere.resource": "neighbour"}),
        "exited",
    );
    let layer = Faulting::new(fake.clone(), PREFIX);
    let instance = instance(layer.clone(), clock.clone(), config());
    let made = made(&clock, &instance, "ours", 1);
    assert_eq!(made.name, "ours");
    let page = now(instance
        .inventory
        .as_ref()
        .expect("an inventory")
        .observe(InventoryQuery::default()))
    .expect("a page");
    assert!(page.complete());
    let names: Vec<&str> = page.resources.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["ours"], "only the instance's own container");

    let writes_before = layer.writes().len();
    let lifecycle = lifecycle(&instance);
    for name in ["impostor", "neighbour", "withcontext-postgres"] {
        for action in LifecycleAction::ALL {
            let refused = now(lifecycle.transition(&context(&clock, 2), transition(name, action)))
                .expect_err("refused");
            assert_eq!(
                refused.reason(),
                reason::SW_PROVIDER_TARGET_ABSENT,
                "{action} {name}"
            );
        }
        let refused = now(captures(&instance).apply(&context(&clock, 2), capture(name)))
            .expect_err("refused");
        assert_eq!(
            refused.reason(),
            reason::SW_PROVIDER_TARGET_ABSENT,
            "capture {name}"
        );
        let allocator = instance.allocator.as_ref().expect("an allocator");
        let plan = allocator
            .plan(AllocationRequest::Delete {
                id: sw_provider_docker::resource_id(name),
                generation: sw_compute::ResourceGeneration(0),
            })
            .expect("a plan");
        let refused = now(allocator.apply(&context(&clock, 4), plan)).expect_err("refused");
        assert_eq!(refused.reason(), reason::SW_PROVIDER_TARGET_ABSENT);
        let refused = now(instance.executor.as_ref().expect("an executor").run(
            &context(&clock, 5),
            RunRequest::home(name, ["true"], SignedDuration::from_secs(30)),
        ))
        .expect_err("refused");
        assert_eq!(refused.reason(), reason::SW_PROVIDER_TARGET_ABSENT);
    }
    assert_eq!(
        layer.writes().len(),
        writes_before,
        "no call that could change a container was sent: {:?}",
        layer.writes()
    );
    for name in ["withcontext-postgres", "forge-docker-test-impostor"] {
        assert_eq!(
            fake.container(name).map(|c| c.status),
            Some("running"),
            "{name}"
        );
    }
    assert!(fake.container("forge-docker-test-neighbour").is_some());
}

/// The live kill gate's lost create answer (`create-lost-0`): the engine made the container and
/// its answer never came back. The allocation answers an unknown outcome, and its lookup finds
/// the container under the attempt, stopped, so nothing is made twice. The machines family
/// starts it in a child of its own.
#[test]
fn a_create_whose_answer_was_lost_is_found_by_its_lookup_and_made_once() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let instance = instance(layer.clone(), clock.clone(), config());
    let allocator = instance.allocator.clone().expect("an allocator");
    let op = context(&clock, 7);
    layer.inject(Fault::once(FaultKind::LoseAnswer, Action::CREATE).on("int-1"));
    let lost = now(allocator.apply(&op, allocator.plan(create("int-1")).expect("a plan")));
    assert!(
        matches!(&lost, Err(ProviderError::OutcomeUnknown { operation, .. }) if *operation == op.attempt.operation),
        "{lost:?}"
    );
    let found = now(allocator.reconcile(&op.lookup(), &create("int-1"))).expect("a lookup");
    assert!(
        matches!(&found, Disposition::Completed { outcome, .. }
            if sw_compute::resource_of(outcome).is_some_and(|r| r.state == MachineState::Stopped)),
        "{found:?}"
    );
    assert_eq!(layer.effects(&Action::CREATE), Some(1));
    assert_eq!(
        layer.effects(&Action::START),
        Some(0),
        "the kind starts nothing"
    );
}

#[test]
fn a_create_held_past_its_deadline_is_found_by_a_daemon_that_remembers_nothing() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let first = instance(layer.clone(), clock.clone(), config());
    let mut op = context(&clock, 7);
    op.deadline = sw_compute::Clock::now(clock.as_ref())
        .checked_add(jiff::SignedDuration::from_mins(1))
        .ok();
    // The engine makes the container and its answer is held past the call's deadline.
    layer.inject(Fault::once(FaultKind::HangAfter, Action::CREATE).on("int-1"));
    let allocator = first.allocator.clone().expect("an allocator");
    let lost = {
        let mut call = allocator.apply(&op, allocator.plan(create("int-1")).expect("a plan"));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(call.as_mut().poll(&mut cx).is_pending());
        clock.advance(jiff::SignedDuration::from_mins(2));
        match call.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(answer) => answer,
            std::task::Poll::Pending => panic!("the call outlived its deadline"),
        }
    };
    assert!(
        matches!(&lost, Err(ProviderError::OutcomeUnknown { operation, .. }) if *operation == op.attempt.operation),
        "{lost:?}"
    );
    op.deadline = None;
    // The daemon restarts: a new instance, which holds nothing of the first.
    let second = instance(layer.clone(), clock.clone(), config());
    let allocator = second.allocator.clone().expect("an allocator");
    let found = now(allocator.reconcile(&op.lookup(), &create("int-1"))).expect("a lookup");
    assert!(
        matches!(&found, Disposition::Completed { outcome, .. }
            if sw_compute::resource_of(outcome).is_some_and(|r| r.name == "int-1" && r.state == MachineState::Stopped)),
        "made under the attempt reads completed, stopped as a create leaves it: {found:?}"
    );
    let other = context(&clock, 8);
    let absent = now(allocator.reconcile(&other.lookup(), &create("int-1"))).expect("a lookup");
    assert!(
        matches!(&absent, Disposition::Absent { proof, .. } if proof.as_str().contains("admits one container") && proof.as_str().contains("Docker engine")),
        "{absent:?}"
    );
    // The same attempt asked again answers the container it made, and makes nothing more.
    let again = now(allocator.apply(&op, allocator.plan(create("int-1")).expect("a plan")))
        .expect("answered");
    assert!(again.repeated);
    assert_eq!(layer.effects(&Action::CREATE), Some(1));
    // Another attempt naming the same machine is refused, and makes nothing.
    let refused = now(allocator.apply(&other, allocator.plan(create("int-1")).expect("a plan")))
        .expect_err("refused");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_RESOURCE_EXISTS);
    assert_eq!(layer.effects(&Action::CREATE), Some(1));
    assert_eq!(layer.effects(&Action::START), Some(0));
}

/// The kind serves all eight verbs and declares them. The machines family composes a create,
/// a restore and a delete from them, and since K1 phase 5 an instance cannot carry a lifecycle
/// program or a checkout, so the kind is told nothing of any managed product's stages or request members.
#[test]
fn the_kind_serves_and_declares_all_eight_verbs() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let instance = instance(fake, clock, config());
    assert!(
        instance.inventory.is_some()
            && instance.allocator.is_some()
            && instance.lifecycle.is_some()
            && instance.captures.is_some()
            && instance.executor.is_some()
            && instance.ready.is_some()
    );
    assert!(instance.host.is_none());
    let declared = sw_provider_docker::factory().expect("the factory").verbs;
    assert_eq!(declared.len(), 8);
    assert_eq!(instance.verbs(), declared);
    assert!(
        instance.capabilities.is_empty(),
        "a kind lists no capability"
    );
}

/// The two verbs the machines family's forced delete of a running machine calls, a stop and
/// then the allocator's delete, each with its answer lost and each asked again from the
/// machine's state by an instance that remembers nothing: the engine stops the container once
/// and removes it once. The stop's lookup reads the container's state, and the delete's reads
/// whether the container stands at the Generation the delete named.
#[test]
fn a_forced_delete_of_a_running_machine_stops_and_removes_once_through_lost_answers() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let first = instance(layer.clone(), clock.clone(), config());
    made(&clock, &first, "m", 1);
    let stop = transition("m", LifecycleAction::Stop);
    let op = context(&clock, 2);
    layer.inject(Fault::once(FaultKind::LoseAnswer, Action::STOP).on("m"));
    let lost = now(lifecycle(&first).transition(&op, stop.clone()));
    assert!(
        matches!(lost, Err(ProviderError::OutcomeUnknown { .. })),
        "{lost:?}"
    );
    let second = instance(layer.clone(), clock.clone(), config());
    let found = now(lifecycle(&second).reconcile(&op.lookup(), &stop)).expect("a lookup");
    assert!(matches!(found, Disposition::Completed { .. }), "{found:?}");
    // The effect runs again from the machine's state: it is stopped, so the stop changes
    // nothing and the delete goes on.
    let again = now(lifecycle(&second).transition(&op, stop)).expect("stopped");
    assert!(!again.changed);
    let listed = now(second
        .inventory
        .as_ref()
        .expect("an inventory")
        .observe(InventoryQuery::default()))
    .expect("a page")
    .find("m")
    .cloned()
    .expect("listed");
    assert_eq!(listed.state, MachineState::Stopped);
    let request = AllocationRequest::Delete {
        id: listed.id.clone(),
        generation: listed.generation,
    };
    let allocator = second.allocator.clone().expect("an allocator");
    layer.inject(Fault::once(FaultKind::LoseAnswer, Action::DELETE).on("m"));
    let lost = now(allocator.apply(&op, allocator.plan(request.clone()).expect("a plan")));
    assert!(
        matches!(lost, Err(ProviderError::OutcomeUnknown { .. })),
        "{lost:?}"
    );
    let third = instance(layer.clone(), clock.clone(), config());
    let gone = now(third
        .allocator
        .clone()
        .expect("an allocator")
        .reconcile(&op.lookup(), &request))
    .expect("a lookup");
    assert!(matches!(gone, Disposition::Completed { .. }), "{gone:?}");
    assert!(fake.container("forge-docker-test-m").is_none());
    assert_eq!(layer.effects(&Action::STOP), Some(1), "one stop");
    assert_eq!(layer.effects(&Action::DELETE), Some(1), "one delete");
}

/// A kind deletes a stopped or broken machine only (decision 5): a running one is refused
/// before any effect, naming its state, and the family stops it first when asked for force.
#[test]
fn a_running_machine_is_refused_a_delete_naming_its_state() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let instance = instance(layer.clone(), clock.clone(), config());
    made(&clock, &instance, "m", 1);
    let refused = delete(&instance, &context(&clock, 2), "m").expect_err("refused");
    let ProviderError::Refused(refusal) = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!(refusal.reason, reason::SW_PROVIDER_ACTION_UNSUPPORTED);
    assert!(refusal.message.contains("running"), "{}", refusal.message);
    assert_eq!(layer.effects(&Action::DELETE), Some(0));
    assert!(fake.container("forge-docker-test-m").is_some());
    now(lifecycle(&instance)
        .transition(&context(&clock, 3), transition("m", LifecycleAction::Stop)))
    .expect("stopped");
    delete(&instance, &context(&clock, 4), "m").expect("deleted");
    assert!(fake.container("forge-docker-test-m").is_none());
    // A dead container is broken, and a delete admits it.
    made(&clock, &instance, "dead", 5);
    fake.set_status("forge-docker-test-dead", "dead");
    delete(&instance, &context(&clock, 6), "dead").expect("a broken machine is deleted");
    assert!(fake.container("forge-docker-test-dead").is_none());
}

fn stopped_machine(clock: &Arc<ManualClock>, instance: &Instance, name: &str, seed: u128) {
    made(clock, instance, name, seed);
    let reply = now(instance.executor.as_ref().expect("an executor").run(
        &context(clock, seed + 1),
        RunRequest::home(
            name,
            ["sh", "-c", "echo forge > /forge-marker"],
            SignedDuration::from_secs(30),
        ),
    ))
    .expect("ran");
    assert_eq!(drain(ran(reply)).last(), Some(&ExecChunk::Exit(0)));
    now(lifecycle(instance).transition(
        &context(clock, seed + 2),
        transition(name, LifecycleAction::Stop),
    ))
    .expect("stopped");
}

/// The session of a command that ran.
fn ran(reply: RunReply) -> sw_compute::ExecSession {
    match reply {
        RunReply::Ran(session) => session,
        RunReply::NotRunning { state } => panic!("the machine is {state}"),
    }
}

fn drain(mut session: sw_compute::ExecSession) -> Vec<ExecChunk> {
    let mut chunks = Vec::new();
    while let Some(chunk) = now(session.stream.next()) {
        chunks.push(chunk.expect("a chunk"));
    }
    chunks
}

#[test]
fn a_checkpoint_captures_a_stopped_machine_once_and_its_lookup_finds_it_after_a_restart() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let first = instance(layer.clone(), clock.clone(), config());
    made(&clock, &first, "m", 1);
    let refused = now(captures(&first).apply(&context(&clock, 2), capture("m")))
        .expect_err("a running machine is not captured");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_ACTION_UNSUPPORTED);
    assert_eq!(layer.effects(&Action::CHECKPOINT), Some(0));
    now(lifecycle(&first).transition(&context(&clock, 3), transition("m", LifecycleAction::Stop)))
        .expect("stopped");

    let op = context(&clock, 4);
    layer.inject(Fault::once(FaultKind::LoseAnswer, Action::CHECKPOINT).on("m"));
    let lost = now(captures(&first).apply(&op, capture("m")));
    assert!(
        matches!(lost, Err(ProviderError::OutcomeUnknown { .. })),
        "{lost:?}"
    );
    let second = instance(layer.clone(), clock.clone(), config());
    let found = now(captures(&second).reconcile(&op.lookup(), &capture("m"))).expect("a lookup");
    let Disposition::Completed { outcome, .. } = found else {
        panic!("the lost capture reads {found:?}");
    };
    let sealed = outcome.native["capture"].clone();
    assert!(
        sealed["image"]
            .as_str()
            .is_some_and(|i| i.starts_with("sha256:")),
        "{sealed}"
    );
    assert_eq!(sealed["machine"], "m");
    assert_eq!(
        sw_compute::capture_of(&outcome).map(|c| c.0),
        sealed["image"].as_str().map(str::to_owned),
        "the capture is its image"
    );
    let again = now(captures(&second).apply(&op, capture("m"))).expect("repeated");
    assert!(again.repeated);
    assert_eq!(again.native["capture"]["image"], sealed["image"]);
    assert_eq!(Some(again.capture.0.as_str()), sealed["image"].as_str());
    assert_eq!(
        layer.effects(&Action::CHECKPOINT),
        Some(1),
        "one commit under one attempt"
    );
    let other = context(&clock, 5);
    let absent =
        now(captures(&second).reconcile(&other.lookup(), &capture("m"))).expect("a lookup");
    assert!(
        matches!(&absent, Disposition::Absent { basis: sw_kernel_types::AbsenceBasis::ConvergingState, proof, .. } if proof.as_str().contains("Docker engine")),
        "{absent:?}"
    );
    let captures: Vec<_> = fake
        .images()
        .into_iter()
        .filter(|i| i.labels.contains_key("dev.fairlycertain.somewhere.capture"))
        .collect();
    assert_eq!(captures.len(), 1);
}

/// The restore to an independent destination, at the provider: a capture leaves the engine as
/// a tarball, the machine and the image are both deleted, the tarball is loaded back, and a new
/// machine created from the capture reads what the first one wrote. A restore through the
/// capture verbs leaves its new machine stopped, and a restore in place is refused.
#[test]
fn a_capture_restores_as_a_new_machine_after_the_machine_and_its_image_are_gone() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let instance = instance(fake.clone(), clock.clone(), config());
    stopped_machine(&clock, &instance, "source", 10);
    let sealed =
        now(captures(&instance).apply(&context(&clock, 20), capture("source"))).expect("captured");
    let image = sealed.native["capture"]["image"]
        .as_str()
        .expect("an image")
        .to_owned();
    let captures = instance.captures.clone().expect("the captures seam");
    let dir = tempfile::tempdir().expect("a directory");
    let tarball = dir.path().join("capture.tar");
    let exported =
        now(captures.export(&context(&clock, 30), &sealed.native, &tarball)).expect("exported");
    assert_eq!(exported.format, sw_provider_docker::FORMAT);
    assert!(
        tarball.exists(),
        "the client streamed the capture into the file"
    );
    delete(&instance, &context(&clock, 21), "source").expect("deleted");
    let engine = Engine::new(fake.clone(), "/var/run/docker.sock".into(), clock.clone());
    now(engine.remove_image(&image, None)).expect("removed");
    assert!(fake.container("forge-docker-test-source").is_none());
    assert!(fake.images().iter().all(|i| i.id != image));

    let loaded = now(captures.import(&context(&clock, 31), &tarball)).expect("imported");
    assert_eq!(loaded.from, image, "the capture comes back under its ID");
    let restore = CaptureRequest::Restore {
        capture: CaptureId(image.clone()),
        into: RestoreInto::new_machine("restored".into(), Spec::default()),
    };
    let restored = now(captures.apply(&context(&clock, 22), restore)).expect("restored");
    assert_eq!(restored.capture.0, image);
    assert_eq!(restored.resource.state, MachineState::Stopped);
    now(lifecycle(&instance).transition(&context(&clock, 24), start("restored"))).expect("started");
    let read = drain(ran(now(instance
        .executor
        .as_ref()
        .expect("an executor")
        .run(
            &context(&clock, 23),
            RunRequest::home(
                "restored",
                ["cat", "/forge-marker"],
                SignedDuration::from_secs(30),
            ),
        ))
    .expect("ran")));
    assert_eq!(
        read,
        [ExecChunk::Stdout(b"forge\n".to_vec()), ExecChunk::Exit(0)]
    );
    let page = now(instance
        .inventory
        .as_ref()
        .expect("an inventory")
        .observe(InventoryQuery::default()))
    .expect("a page");
    assert_eq!(
        page.resources
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        ["restored"]
    );
    let refused = now(captures.export(
        &context(&clock, 32),
        &json!({"capture": {"image": "sha256:0000"}}),
        &dir.path().join("none.tar"),
    ))
    .expect_err("not a capture");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_TARGET_ABSENT);

    let fork = CaptureRequest::Restore {
        capture: CaptureId(image.clone()),
        into: RestoreInto::new_machine("fork".into(), Spec::default()),
    };
    let forked = now(captures.apply(&context(&clock, 40), fork.clone())).expect("restored");
    assert_eq!(forked.resource.state, MachineState::Stopped);
    assert_eq!(forked.capture.0, image);
    let found = now(captures.reconcile(&context(&clock, 40).lookup(), &fork)).expect("a lookup");
    assert!(
        matches!(&found, Disposition::Completed { outcome, .. } if sw_compute::resource_of(outcome).is_some_and(|r| r.id == forked.resource.id)),
        "{found:?}"
    );
    let in_place = CaptureRequest::Restore {
        capture: CaptureId(image),
        into: RestoreInto::InPlace {
            resource: "fork".into(),
            generation: forked.resource.generation,
        },
    };
    // Track D: the stopped copy is put back to the capture in place. It keeps its name and
    // resource ID on a new container, no staged container is left, and its Generation moves.
    captures.plan(&in_place).expect("served in place");
    let reverted = now(captures.apply(&context(&clock, 41), in_place.clone())).expect("reverted");
    assert_eq!(reverted.resource.id, forked.resource.id);
    assert_eq!(reverted.resource.state, MachineState::Stopped);
    assert_ne!(reverted.resource.generation, forked.resource.generation);
    assert_ne!(reverted.resource.external_id, forked.resource.external_id);
    let found =
        now(captures.reconcile(&context(&clock, 41).lookup(), &in_place)).expect("a lookup");
    assert!(
        matches!(&found, Disposition::Completed { outcome, .. } if sw_compute::resource_of(outcome).is_some_and(|r| r.id == forked.resource.id)),
        "{found:?}"
    );
    let staged: Vec<String> = fake
        .containers()
        .into_iter()
        .filter(|c| c.name.contains("fork-r"))
        .map(|c| c.name)
        .collect();
    assert!(staged.is_empty(), "staged containers left: {staged:?}");
    // The capture retired: its tag goes, the image the copy uses stays untagged, and
    // nothing restores from it again.
    let retire = CaptureRequest::Retire {
        capture: forked.capture.clone(),
        resource: "fork".into(),
    };
    let retired = now(captures.apply(&context(&clock, 42), retire.clone())).expect("retired");
    assert!(!retired.repeated);
    let found = now(captures.reconcile(&context(&clock, 42).lookup(), &retire)).expect("a lookup");
    assert!(matches!(found, Disposition::Completed { .. }), "{found:?}");
    let again = CaptureRequest::Restore {
        capture: forked.capture,
        into: RestoreInto::new_machine("again".into(), Spec::default()),
    };
    let refused = now(captures.apply(&context(&clock, 43), again)).expect_err("retired");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_TARGET_ABSENT);
}

/// A restore in place renames its staged container and a retire removes a capture's tag, as
/// the engine answered each on 14 November 2026.
#[test]
fn a_rename_and_an_untag_are_sent_as_recorded() {
    let replay = Replay::of(&["container-rename", "image-untag"]);
    let engine = Engine::new(replay, "/var/run/docker.sock".into(), clock());
    assert_eq!(
        now(engine.rename(
            "forge-docker-test-rec-int-1-r0123abcd",
            "forge-docker-test-rec-int-1",
            None
        )),
        Ok(())
    );
    assert_eq!(
        now(engine.untag("forge-docker-test-rec-int-1:capture-0123456789abcdef", None)),
        Ok(sw_provider_docker::Removed::Now)
    );
    assert_eq!(
        recorded("image-untag-in-use")["response"]["status"],
        409,
        "without force the engine keeps the last tag of an image a container uses"
    );
}

/// Run is non-replayable unless the family declares its command a read or idempotent (F147),
/// so the kind keeps no memory of runs. Before K1's phase 4 the same attempt asked again
/// answered the first session's output from memory, which a restart lost. Now each call
/// runs its command, a run's lookup answers unknown, a stopped machine answers that it is
/// not running, and the command runs in the directory the request names under the home.
#[test]
fn a_command_answers_its_exit_and_runs_only_in_a_running_machine() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let instance = instance(layer.clone(), clock.clone(), config());
    made(&clock, &instance, "m", 1);
    let executor = instance.executor.clone().expect("an executor");
    let op = context(&clock, 2);
    let request = || {
        RunRequest::home("m", ["echo", "hello"], SignedDuration::from_secs(30))
            .under_home(GuestPath::new("work/app").expect("a path"))
    };
    let first = drain(ran(now(executor.run(&op, request())).expect("ran")));
    assert_eq!(
        first,
        [
            ExecChunk::Stdout(b"ran echo hello\n".to_vec()),
            ExecChunk::Exit(0)
        ]
    );
    assert_eq!(
        fake.execs().last(),
        Some(&(
            vec!["echo".to_owned(), "hello".to_owned()],
            "/root/work/app".to_owned()
        )),
        "the image runs as root, so the home is /root"
    );
    assert_eq!(layer.effects(&Action::EXEC), Some(1));
    let read = now(executor.reconcile(&op.lookup(), &request())).expect("a lookup");
    assert!(
        matches!(read, Disposition::Unknown { .. }),
        "the engine keeps no attempt identity on an exec: {read:?}"
    );
    assert_eq!(
        layer.effects(&Action::EXEC),
        Some(1),
        "a lookup runs nothing"
    );
    let again = drain(ran(now(executor.run(&op, request())).expect("ran")));
    assert_eq!(again, first);
    assert_eq!(
        layer.effects(&Action::EXEC),
        Some(2),
        "asked again, the command runs again: the kind remembers no run"
    );
    let failed = drain(ran(now(executor.run(
        &context(&clock, 3),
        RunRequest::home("m", ["false"], SignedDuration::from_secs(30)),
    ))
    .expect("ran")));
    assert_eq!(failed, [ExecChunk::Exit(1)], "a status is an answer");
    assert_eq!(
        fake.execs().last().map(|(_, dir)| dir.as_str()),
        Some("/root")
    );
    let mut stdin = RunRequest::home("m", ["cat"], SignedDuration::from_secs(30));
    stdin.stdin = Some(b"hello\0docker\n".to_vec());
    let echoed = drain(ran(
        now(executor.run(&context(&clock, 4), stdin)).expect("ran")
    ));
    assert_eq!(
        echoed,
        [
            ExecChunk::Stdout(b"hello\0docker\n".to_vec()),
            ExecChunk::Exit(0)
        ]
    );
    assert!(
        fake.container("forge-docker-test-m")
            .expect("container")
            .staged
            .is_empty(),
        "staged stdin file was unlinked by the wrapper"
    );
    now(lifecycle(&instance)
        .transition(&context(&clock, 5), transition("m", LifecycleAction::Stop)))
    .expect("stopped");
    let stopped = now(executor.run(&context(&clock, 6), request())).expect("answered");
    assert!(
        matches!(
            stopped,
            RunReply::NotRunning {
                state: MachineState::Stopped
            }
        ),
        "{stopped:?}"
    );
    assert_eq!(
        layer.effects(&Action::EXEC),
        Some(4),
        "nothing ran in a stopped machine"
    );
    assert_eq!(
        layer.effects(&Action::START),
        Some(1),
        "and nothing started"
    );
}

#[test]
fn the_readiness_checklist_reads_the_engine_and_the_image() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let instance = instance(fake.clone(), clock.clone(), config());
    let ready = instance.ready.clone().expect("a checklist");
    assert_eq!(ready.steps(), ["docker-engine", "docker-image"]);
    for step in ready.steps() {
        assert!(now(ready.check(&step)).expect("read").holds, "{step}");
    }
    let mut other = config();
    other["image"] = json!(format!("forge-docker-test-none@sha256:{}", "0".repeat(64)));
    let missing = sw_provider_docker::factory().expect("a factory");
    let mut registry = InstanceRegistry::new();
    registry.register(missing).expect("registered");
    let instance = registry
        .configure(&instance_config(other), &deps(fake, clock))
        .expect("configured")
        .clone();
    let reading = now(instance
        .ready
        .as_ref()
        .expect("a checklist")
        .check("docker-image"))
    .expect("read");
    assert!(
        !reading.holds
            && reading
                .fix
                .as_deref()
                .is_some_and(|f| f.starts_with("docker pull"))
    );
}

#[test]
fn the_conformance_suite_passes_every_line_over_the_fake_engine() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let seeded = instance(layer.clone(), clock.clone(), config());
    now(seeded.allocator.as_ref().expect("an allocator").apply(
        &context(&clock, SEED),
        seeded
            .allocator
            .as_ref()
            .expect("an allocator")
            .plan(AllocationRequest::Create {
                name: Some("seed".into()),
                spec: Spec::default(),
                purpose: None,
                metadata: Default::default(),
                ttl_seconds: None,
                reap_action: None,
                lease_until: None,
            })
            .expect("a plan"),
    ))
    .expect("seeded");
    // A paused machine takes neither a start nor a stop, which the unsupported-actions line
    // holds the kind to.
    made(&clock, &seeded, "paused", SEED + 1);
    fake.set_status("forge-docker-test-paused", "paused");
    let mut factory = sw_provider_docker::factory().expect("the factory");
    let build = factory.build.clone();
    let faults: Arc<dyn Faults> = layer.clone();
    factory.build = Arc::new(move |factory, config, deps| {
        let mut instance = build(factory, config, deps)?;
        // The fault layer takes the suite's fault points at the socket.
        instance.faults = Some(faults.clone());
        Ok(instance)
    });
    let mut harness = Harness::new(
        InstanceId::new("docker-test").expect("an ID"),
        clock.clone(),
    );
    harness.configuration = config();
    harness.seeded = Some("seed".into());
    harness.deps = deps(layer.clone(), clock.clone());
    // The fake engine binds a channel by its path only.
    harness.channels = Some(["/fake/channel-a".into(), "/fake/channel-b".into()]);
    let report = conformance::run(factory, harness).expect("the suite runs");
    eprint!("{report}");
    for line in &report.lines {
        for (part, outcome) in &line.parts {
            let excused = matches!(
                (line.line, outcome),
                (Line::KilledMidCall, Outcome::Skipped(_))
                    | (Line::CredentialsExpired, Outcome::NotDeclared(_))
                    | (Line::PreviewAccess, Outcome::NotDeclared(_))
                    | (Line::ServerTtlCeiling, Outcome::NotDeclared(_))
                    | (Line::AccountScopePrivacy, Outcome::NotDeclared(_))
            );
            if !excused {
                assert_eq!(*outcome, Outcome::Passed, "{}: {part}", line.line);
            }
        }
    }
    assert_eq!(report.lines.len(), Line::ALL.len());
    let left: Vec<String> = fake
        .containers()
        .into_iter()
        .map(|c| c.name)
        .filter(|n| n != "forge-docker-test-seed" && n != "forge-docker-test-paused")
        .collect();
    assert!(left.is_empty(), "the suite left {left:?}");
    assert_eq!(
        fake.container("forge-docker-test-seed").map(|c| c.status),
        Some("exited"),
        "the suite left the seeded machine at rest"
    );
}

/// The campaign's "Second daemon with its own store asks ... for a held VM: fences by owner
/// and refuses" (F58). A daemon with a store of its own never ran under the maker's
/// identity, so the instance refuses its writes to the maker's machine before any change,
/// until a person's adoption moves the machine to it. From then on the maker is refused.
#[test]
fn a_second_daemon_is_refused_a_held_machine_until_it_adopts_it() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let instance = instance(layer.clone(), clock.clone(), config());
    made(&clock, &instance, "m", 1);
    let container = fake.container("forge-docker-test-m").expect("made");
    assert_eq!(
        container.labels["dev.fairlycertain.somewhere.daemon"],
        daemon(1).to_string(),
        "the container carries the daemon that made it"
    );
    let second = sw_kernel_types::DaemonIdentity::alone(daemon(2));
    let writes = layer.writes().len();
    let refused = now(lifecycle(&instance).transition(
        &as_daemon(&clock, 2, second.clone()),
        transition("m", LifecycleAction::Stop),
    ))
    .expect_err("refused");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_OWNER_CONFLICT);
    let refused =
        delete(&instance, &as_daemon(&clock, 3, second.clone()), "m").expect_err("refused");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_OWNER_CONFLICT);
    assert_eq!(
        layer.writes().len(),
        writes,
        "nothing changed on the engine"
    );
    assert_eq!(
        fake.container("forge-docker-test-m").map(|c| c.status),
        Some("running")
    );

    now(lifecycle(&instance).adopt(&as_daemon(&clock, 4, second.clone()), "m")).expect("adopted");
    now(lifecycle(&instance).transition(
        &as_daemon(&clock, 5, second),
        transition("m", LifecycleAction::Stop),
    ))
    .expect("the adopter stops it");
    let refused = now(lifecycle(&instance).transition(&context(&clock, 6), start("m")))
        .expect_err("the maker is refused once another daemon adopted the machine");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_OWNER_CONFLICT);
    assert_eq!(fake.volumes().len(), 1, "one owner record");
}

/// The campaign's "Original host returns while its replacement is being restored: old
/// access is rejected where revoked" (F58). The restored daemon has a new identity, and its
/// store's earlier one is the original's. While its transfer is live the kernel runs none of
/// its effects, so the engine still takes the original's writes. Its first write after a
/// person establishes its ownership revokes the original on the instance, and from then on
/// the original is refused while the restored daemon writes what the original made.
#[test]
fn a_restored_daemon_revokes_the_original_with_its_first_write() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let instance = instance(layer.clone(), clock.clone(), config());
    made(&clock, &instance, "m", 1);
    // Before the restored daemon writes, nothing on the engine names the original replaced.
    now(lifecycle(&instance)
        .transition(&context(&clock, 2), transition("m", LifecycleAction::Stop)))
    .expect("the original's write before any revocation");
    let restored = sw_kernel_types::DaemonIdentity {
        id: daemon(3),
        earlier: vec![daemon(1)],
    };
    now(lifecycle(&instance).transition(&as_daemon(&clock, 3, restored.clone()), start("m")))
        .expect("the restored daemon writes what the original made");
    let writes = layer.writes().len();
    let refused = now(lifecycle(&instance)
        .transition(&context(&clock, 4), transition("m", LifecycleAction::Stop)))
    .expect_err("the original is revoked");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_OWNER_REVOKED);
    let allocator = instance.allocator.clone().expect("an allocator");
    let refused = now(allocator.apply(
        &context(&clock, 5),
        allocator.plan(create("n")).expect("a plan"),
    ))
    .expect_err("the original makes nothing either");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_OWNER_REVOKED);
    assert_eq!(
        layer.writes().len(),
        writes,
        "nothing changed on the engine"
    );
    now(lifecycle(&instance).transition(
        &as_daemon(&clock, 6, restored),
        transition("m", LifecycleAction::Stop),
    ))
    .expect("the restored daemon goes on");
}

/// The volume exchanges of the fence, recorded live on 10 November 2026 (unit L2): the
/// engine answers 201 to a create of a volume that exists already and keeps that volume's
/// own labels, dates a volume to the second in the host's offset, and answers 404 to a
/// second delete. The recorded volumes are the instance's own by name and labels.
#[test]
fn the_recorded_volume_exchanges_decode_and_are_the_instances_own() {
    use sw_provider_docker::owner::VolumeRole;
    use sw_provider_docker::wire::{Volume, VolumeList};
    let owner = Owner::new("recording", Some(PREFIX)).expect("an owner");
    let first: Volume = decoded("volume-create");
    let again: Volume = decoded("volume-create-again");
    assert_eq!(
        (status("volume-create"), status("volume-create-again")),
        (201, 201)
    );
    assert_eq!(
        recorded("volume-create-again")["request"]["body"]["Labels"]["dev.fairlycertain.somewhere.daemon"],
        "dmn_01m7rec0rd1ngb000000000000",
        "the second create asked for another daemon"
    );
    assert_eq!(
        again.labels, first.labels,
        "the engine keeps the volume's own labels"
    );
    let second: Volume = decoded("volume-create-second");
    let at = |v: &Volume| v.created_at.parse::<jiff::Timestamp>().expect("a date");
    assert_eq!(
        at(&first),
        at(&second),
        "two volumes in one second carry one date"
    );
    assert!(
        !first.created_at.ends_with('Z'),
        "the engine writes the host's offset"
    );
    assert_eq!(
        owner.volume_role(&first.name, &first.labels),
        Some(VolumeRole::OwnerRecord {
            resource: "rec".into(),
            daemon: "dmn_01m7rec0rd1nga000000000000".into(),
            container: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        })
    );
    let listed: VolumeList = decoded("volumes-by-resource");
    assert_eq!(listed.volumes.map(|v| v.len()), Some(2));
    let revoked: VolumeList = decoded("volumes-revoked");
    let revoked = revoked.volumes.expect("rows");
    assert_eq!(
        owner.volume_role(&revoked[0].name, &revoked[0].labels),
        Some(VolumeRole::Revocation {
            daemon: "dmn_01m7rec0rd1nga000000000000".into()
        })
    );
    assert_eq!(
        (status("volume-delete"), status("volume-delete-again")),
        (204, 404)
    );
    assert_eq!(
        Owner::new("someone-else", Some(PREFIX))
            .expect("an owner")
            .volume_role(&first.name, &first.labels),
        None,
        "another instance's volume is never its own"
    );
}

/// The hard safety rule for volumes (unit L2): another instance's owner record and
/// revocation, a volume with the instance's label under a name it does not give, and an
/// unlabelled volume under its prefix are never read and never removed, even when the
/// engine ignores the label filter.
#[test]
fn a_volume_the_instance_does_not_own_is_never_read_or_removed() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    *fake
        .ignore_filters
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = true;
    let layer = Faulting::new(fake.clone(), PREFIX);
    let instance = instance(layer.clone(), clock.clone(), config());
    made(&clock, &instance, "m", 1);
    let id = fake.container("forge-docker-test-m").expect("made").id;
    let me = daemon(1).to_string();
    let other = daemon(2).to_string();
    let foreign = [
        (
            format!("forge-docker-test-revoked.{me}"),
            json!({"dev.fairlycertain.somewhere.instance": "someone-else", "dev.fairlycertain.somewhere.revoked": me}),
        ),
        (
            format!("forge-docker-test-m.owner.{other}.{}", &id[..12]),
            json!({"dev.fairlycertain.somewhere.instance": "someone-else", "dev.fairlycertain.somewhere.resource": "m",
                   "dev.fairlycertain.somewhere.daemon": other, "dev.fairlycertain.somewhere.container": id}),
        ),
        (
            "withcontext-data".to_owned(),
            json!({"dev.fairlycertain.somewhere.instance": "docker-test", "dev.fairlycertain.somewhere.resource": "m",
                   "dev.fairlycertain.somewhere.daemon": other, "dev.fairlycertain.somewhere.container": id}),
        ),
        (format!("forge-docker-test-m.owner.{other}"), json!({})),
    ];
    for (name, labels) in &foreign {
        fake.foreign_volume(name, labels.clone());
    }
    now(lifecycle(&instance)
        .transition(&context(&clock, 2), transition("m", LifecycleAction::Stop)))
    .expect("no foreign volume revokes the maker or moves its machine");
    now(lifecycle(&instance).adopt(&context(&clock, 3), "m")).expect("adopted");
    now(lifecycle(&instance)
        .transition(&context(&clock, 5), transition("m", LifecycleAction::Stop)))
    .expect("stopped");
    delete(&instance, &context(&clock, 4), "m").expect("deleted");
    let left: Vec<String> = fake.volumes().into_iter().map(|v| v.name).collect();
    for (name, _) in &foreign {
        assert!(left.contains(name), "{name} was removed: {left:?}");
    }
}

/// Track D's restore in place on the fake engine (D1 commit 1): an answer lost after each of
/// its steps, the staged create, the old container's removal and the rename, is asked again
/// under the same attempt and converges on one container under the machine's name, carrying
/// the attempt's label, with nothing staged left. The restore moves the fence by owner with
/// the machine: a daemon that does not own it is refused before any change, and after a
/// revert by the daemon that adopted it, the maker is refused (F58).
#[test]
fn a_restore_in_place_converges_after_each_lost_step_and_keeps_the_fence() {
    for step in ["create", "delete", "restore"] {
        let clock = clock();
        let fake = FakeEngine::new(clock.clone());
        let layer = Faulting::new(fake.clone(), PREFIX);
        let instance = instance(layer.clone(), clock.clone(), config());
        made(&clock, &instance, "m", 1);
        let second = sw_kernel_types::DaemonIdentity::alone(daemon(2));
        now(lifecycle(&instance).adopt(&as_daemon(&clock, 2, second.clone()), "m"))
            .expect("adopted");
        now(lifecycle(&instance).transition(
            &as_daemon(&clock, 3, second.clone()),
            transition("m", LifecycleAction::Stop),
        ))
        .expect("stopped");
        let taken =
            now(captures(&instance).apply(&as_daemon(&clock, 4, second.clone()), capture("m")))
                .expect("captured");
        let listed = |instance: &Instance| {
            now(instance
                .inventory
                .as_ref()
                .expect("an inventory")
                .observe(InventoryQuery::default()))
            .expect("a page")
            .find("m")
            .cloned()
            .expect("listed")
        };
        let before = listed(&instance);
        let request = CaptureRequest::Restore {
            capture: taken.capture.clone(),
            into: RestoreInto::InPlace {
                resource: "m".into(),
                generation: before.generation,
            },
        };
        let refused = now(captures(&instance).apply(&context(&clock, 5), request.clone()))
            .expect_err("the maker no longer owns it");
        assert_eq!(
            refused.reason(),
            reason::SW_PROVIDER_OWNER_CONFLICT,
            "{step}"
        );
        let writes = layer.writes().len();
        let op = as_daemon(&clock, 6, second.clone());
        layer.inject(sw_compute::Fault::once(
            sw_compute::FaultKind::LoseAnswer,
            Action::new(step),
        ));
        let lost = now(captures(&instance).apply(&op, request.clone()));
        assert!(
            matches!(lost, Err(ProviderError::OutcomeUnknown { .. })),
            "{step}: {lost:?}"
        );
        assert!(layer.writes().len() > writes, "{step}: the step ran");
        let again = now(captures(&instance).apply(&op, request.clone())).expect("converged");
        assert_eq!(again.resource.id, before.id, "{step}");
        let found = now(captures(&instance).reconcile(&op.lookup(), &request)).expect("a lookup");
        assert!(
            matches!(found, Disposition::Completed { .. }),
            "{step}: {found:?}"
        );
        let containers: Vec<String> = fake
            .containers()
            .into_iter()
            .map(|c| c.name)
            .filter(|n| n.starts_with("forge-docker-test-m"))
            .collect();
        assert_eq!(containers, ["forge-docker-test-m"], "{step}");
        let c = fake.container("forge-docker-test-m").expect("the machine");
        assert_eq!(
            c.labels["dev.fairlycertain.somewhere.attempt"],
            op.key.as_str(),
            "{step}"
        );
        assert_eq!(c.image, taken.capture.0, "{step}: made from the capture");
        assert_eq!(
            layer.effects(&Action::RESTORE),
            Some(1),
            "{step}: renamed once"
        );
        let refused = now(lifecycle(&instance).transition(&context(&clock, 7), start("m")))
            .expect_err("the maker is refused after the revert");
        assert_eq!(
            refused.reason(),
            reason::SW_PROVIDER_OWNER_CONFLICT,
            "{step}"
        );
        now(lifecycle(&instance).transition(&as_daemon(&clock, 8, second.clone()), start("m")))
            .expect("the owner starts it");
    }
}

/// Two owner records the engine dates in the same second contest the machine (unit L2): no
/// daemon may write it until one adopts it again, which removes the other record.
#[test]
fn two_owner_records_in_one_second_contest_the_machine_until_an_adoption() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let instance = instance(layer.clone(), clock.clone(), config());
    made(&clock, &instance, "m", 1);
    let id = fake.container("forge-docker-test-m").expect("made").id;
    for n in [1, 2] {
        let d = daemon(n).to_string();
        fake.foreign_volume(
            &format!("forge-docker-test-m.owner.{d}.{}", &id[..12]),
            json!({"dev.fairlycertain.somewhere.instance": "docker-test", "dev.fairlycertain.somewhere.resource": "m",
                   "dev.fairlycertain.somewhere.daemon": d, "dev.fairlycertain.somewhere.container": id}),
        );
    }
    let refused = now(lifecycle(&instance)
        .transition(&context(&clock, 2), transition("m", LifecycleAction::Stop)))
    .expect_err("contested");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_OWNER_CONFLICT);
    now(lifecycle(&instance).adopt(&context(&clock, 3), "m")).expect("adopted again");
    assert_eq!(
        fake.volumes().len(),
        1,
        "the adoption removed the other record"
    );
    now(lifecycle(&instance)
        .transition(&context(&clock, 4), transition("m", LifecycleAction::Stop)))
    .expect("the adopter writes");
}

/// An owner record names one container (unit L2): a record a delete left behind does not
/// make another daemon the owner of a machine made again under the same name.
#[test]
fn an_owner_record_of_a_deleted_container_counts_for_nothing() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let instance = instance(layer.clone(), clock.clone(), config());
    let other = daemon(2).to_string();
    let gone = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    fake.foreign_volume(
        &format!("forge-docker-test-m.owner.{other}.{}", &gone[..12]),
        json!({"dev.fairlycertain.somewhere.instance": "docker-test", "dev.fairlycertain.somewhere.resource": "m",
               "dev.fairlycertain.somewhere.daemon": other, "dev.fairlycertain.somewhere.container": gone}),
    );
    made(&clock, &instance, "m", 1);
    now(lifecycle(&instance)
        .transition(&context(&clock, 2), transition("m", LifecycleAction::Stop)))
    .expect("the maker writes its new machine");
}

/// A create in flight across the upgrade to K1 carries the attempt label the kind derived
/// itself before the contract's key. A daemon built after the upgrade finds that container
/// under the same attempt: the allocator's lookup reads it completed, and the allocation asked
/// again answers it and makes nothing more. The machines family then starts it.
#[test]
fn a_container_labelled_before_k1_is_found_under_its_attempt() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let op = context(&clock, 7);
    let labels = sw_provider_docker::AttemptLabels::of(&op.attempt, &op.key);
    assert_ne!(labels.before_k1(), labels.key(), "the two keys differ");
    assert_eq!(
        labels.key(),
        op.key.as_str(),
        "new work carries the contract's key"
    );
    fake.foreign(
        &format!("{PREFIX}int-1"),
        json!({
            "dev.fairlycertain.somewhere.instance": "docker-test",
            "dev.fairlycertain.somewhere.resource": "int-1",
            "dev.fairlycertain.somewhere.attempt": labels.before_k1(),
            "dev.fairlycertain.somewhere.daemon": daemon(1).to_string(),
        }),
        "created",
    );
    let instance = instance(layer.clone(), clock.clone(), config());
    let allocator = instance.allocator.clone().expect("an allocator");
    let found = now(allocator.reconcile(&op.lookup(), &create("int-1"))).expect("a lookup");
    assert!(
        matches!(&found, Disposition::Completed { outcome, .. }
            if sw_compute::resource_of(outcome).is_some_and(|r| r.name == "int-1")),
        "{found:?}"
    );
    let again = now(allocator.apply(&op, allocator.plan(create("int-1")).expect("a plan")))
        .expect("answered");
    assert!(again.repeated);
    assert_eq!(layer.effects(&Action::CREATE), Some(0), "nothing more made");
    assert_eq!(fake.containers().len(), 1);
}

/// The lookup of a delete reads the engine alone: absent while the container stands at the
/// Generation the delete names, refused at another Generation, and completed once it is
/// gone, from an instance that never saw the delete (F147).
#[test]
fn a_delete_is_looked_up_by_its_request_from_an_instance_that_remembers_nothing() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let layer = Faulting::new(fake.clone(), PREFIX);
    let first = instance(layer.clone(), clock.clone(), config());
    let allocator = first.allocator.clone().expect("an allocator");
    let made = now(allocator.apply(
        &context(&clock, 1),
        allocator
            .plan(AllocationRequest::Create {
                name: Some("m".into()),
                spec: Spec::default(),
                purpose: None,
                metadata: Default::default(),
                ttl_seconds: None,
                reap_action: None,
                lease_until: None,
            })
            .expect("a plan"),
    ))
    .expect("made")
    .resource;
    let delete = AllocationRequest::Delete {
        id: made.id.clone(),
        generation: made.generation,
    };
    let op = context(&clock, 2);
    let second = instance(layer.clone(), clock.clone(), config());
    let lookup = second.allocator.clone().expect("an allocator");
    let before = now(lookup.reconcile(&op.lookup(), &delete)).expect("a lookup");
    assert!(
        matches!(&before, Disposition::Absent { proof, .. } if proof.as_str().contains("still stands")),
        "{before:?}"
    );
    let moved = AllocationRequest::Delete {
        id: made.id.clone(),
        generation: sw_compute::ResourceGeneration(made.generation.0 + 1),
    };
    let refused = now(lookup.reconcile(&op.lookup(), &moved)).expect_err("refused");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_TARGET_CHANGED);
    now(allocator.apply(&op, allocator.plan(delete.clone()).expect("a plan"))).expect("deleted");
    let third = instance(layer.clone(), clock.clone(), config());
    let after = now(third
        .allocator
        .clone()
        .expect("an allocator")
        .reconcile(&op.lookup(), &delete))
    .expect("a lookup");
    assert!(
        matches!(&after, Disposition::Completed { outcome, .. }
            if sw_compute::resource_of(outcome).is_some_and(|r| r.id == made.id)),
        "{after:?}"
    );
}
