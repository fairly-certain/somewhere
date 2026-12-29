//! Unix socket listener validation, host mount-namespace check, hyper HTTP/1 server,
//! 5-second supervisor loop, and graceful shutdown drain.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use sw_compute::{Clock, SystemClock};
use sw_machined_core::protocol::{PROTOCOL_VERSION, REGISTRY_SCHEMA};
use sw_machined_drivers::HostDrivers;
use sw_machined_store::RegistryStore;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tracing::{info, warn};

use crate::error::{ServerError, ServerResult};
use crate::middleware::PeerUid;
use crate::routes::build_router;
use crate::state::AppState;

const SUPERVISOR_INTERVAL: Duration = Duration::from_secs(5);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Options controlling `serve`.
#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub group_id: u32,
}

/// Handle returned by [`RuntimeServer::start`] for tests and embedders.
#[derive(Debug)]
pub struct RuntimeServer {
    pub socket: PathBuf,
    pub state: AppState,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinSet<ServerResult<()>>>,
}

impl RuntimeServer {
    /// Starts the Unix-socket daemon server in a background task owned by this handle.
    pub fn start(
        store: Arc<RegistryStore>,
        drivers: Arc<HostDrivers>,
        socket: PathBuf,
        group_id: u32,
    ) -> ServerResult<Self> {
        let state_dir = store.state_dir().to_path_buf();
        let state = AppState::new(store, drivers, state_dir);
        state.recover_on_startup()?;
        let listener = listen_runtime(&socket, group_id)?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task_state = state.clone();
        let task_socket = socket.clone();
        let mut task = JoinSet::new();
        task.spawn(
            async move { serve_listener(task_state, listener, task_socket, shutdown_rx).await },
        );
        Ok(Self {
            socket,
            state,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    /// Signals graceful shutdown and waits for the listener, supervisor, and drain to finish.
    pub async fn shutdown(mut self) -> ServerResult<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut set) = self.task.take()
            && let Some(joined) = set.join_next().await
        {
            return joined
                .map_err(|err| ServerError::internal("server-task-panic", err.to_string()))?;
        }
        Ok(())
    }
}

/// Protects storage mounts from a service-local mount namespace on Linux.
#[cfg(target_os = "linux")]
pub fn check_host_mount_namespace() -> ServerResult<()> {
    use std::os::unix::fs::MetadataExt as _;

    let self_ns = std::fs::metadata("/proc/self/ns/mnt").map_err(|err| {
        ServerError::internal(
            "mount-namespace-error",
            format!("inspect runtime mount namespace: {err}"),
        )
    })?;
    let host_ns = std::fs::metadata("/proc/1/ns/mnt").map_err(|err| {
        ServerError::internal(
            "mount-namespace-error",
            format!("inspect host mount namespace: {err}"),
        )
    })?;
    if self_ns.dev() != host_ns.dev() || self_ns.ino() != host_ns.ino() {
        return Err(ServerError::forbidden(
            "mount-namespace-mismatch",
            "the Forge host runtime must share PID 1's mount namespace; remove mount namespacing from sw-machined.service",
        ));
    }
    Ok(())
}

/// Non-Linux stub returning the standard unsupported-platform error.
#[cfg(not(target_os = "linux"))]
pub fn check_host_mount_namespace() -> ServerResult<()> {
    Err(ServerError::new(
        axum::http::StatusCode::NOT_IMPLEMENTED,
        "unsupported-platform",
        sw_machined_drivers::UNSUPPORTED_LINUX_MSG,
    ))
}

fn validate_clean_abs_path(path: &Path) -> ServerResult<()> {
    if !path.is_absolute() {
        return Err(ServerError::bad_request(
            "invalid-socket-path",
            "runtime socket requires a clean absolute path",
        ));
    }
    let text = path.to_str().ok_or_else(|| {
        ServerError::bad_request("invalid-socket-path", "runtime socket path must be UTF-8")
    })?;
    if text.len() > 1 && text.ends_with('/') {
        return Err(ServerError::bad_request(
            "invalid-socket-path",
            "runtime socket requires a clean absolute path",
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::CurDir | Component::ParentDir) {
            return Err(ServerError::bad_request(
                "invalid-socket-path",
                "runtime socket requires a clean absolute path",
            ));
        }
    }
    Ok(())
}

/// Validates and binds the `0660` Unix socket inside a `0750` owner/group-checked directory.
#[cfg(unix)]
pub fn listen_runtime(socket: &Path, group_id: u32) -> ServerResult<UnixListener> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

    use rustix::fs::{AtFlags, Gid, Mode, Uid, chmod, chownat};

    validate_clean_abs_path(socket)?;
    let directory = socket.parent().ok_or_else(|| {
        ServerError::bad_request("invalid-socket-path", "socket path must have a parent dir")
    })?;
    let euid = rustix::process::geteuid().as_raw();

    match std::fs::create_dir(directory) {
        Ok(()) => {
            chownat(
                rustix::fs::CWD,
                directory,
                Some(Uid::from_raw(euid)),
                Some(Gid::from_raw(group_id)),
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|err| {
                ServerError::internal("socket-dir-chown", format!("chown socket dir: {err}"))
            })?;
            chmod(directory, Mode::from_raw_mode(0o750)).map_err(|err| {
                ServerError::internal("socket-dir-chmod", format!("chmod socket dir: {err}"))
            })?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(ServerError::internal(
                "socket-dir-create",
                format!("create {}: {err}", directory.display()),
            ));
        }
    }

    let dir_meta = std::fs::symlink_metadata(directory).map_err(|err| {
        ServerError::internal(
            "socket-dir-stat",
            format!("lstat {}: {err}", directory.display()),
        )
    })?;
    if !dir_meta.is_dir()
        || dir_meta.file_type().is_symlink()
        || (dir_meta.permissions().mode() & 0o777) != 0o750
        || dir_meta.uid() != euid
        || dir_meta.gid() != group_id
    {
        return Err(ServerError::forbidden(
            "socket-dir-invalid",
            "runtime socket directory must be owned by the service, mode 0750, with the configured administration group",
        ));
    }

    if let Ok(existing) = std::fs::symlink_metadata(socket) {
        if !existing.file_type().is_socket() {
            return Err(ServerError::conflict(
                "socket-path-not-socket",
                "refusing to replace a non-socket at the runtime socket path",
            ));
        }
        match std::os::unix::net::UnixStream::connect(socket) {
            Ok(stream) => {
                drop(stream);
                return Err(ServerError::conflict(
                    "socket-already-live",
                    "runtime socket already has a live listener",
                ));
            }
            Err(err)
                if err.raw_os_error() == Some(rustix::io::Errno::CONNREFUSED.raw_os_error()) =>
            {
                std::fs::remove_file(socket).map_err(|rm_err| {
                    ServerError::internal("socket-remove-stale", rm_err.to_string())
                })?;
            }
            Err(err) => {
                return Err(ServerError::internal(
                    "socket-probe-failed",
                    format!("cannot establish whether runtime socket is stale: {err}"),
                ));
            }
        }
    }

    let listener = UnixListener::bind(socket).map_err(|err| {
        ServerError::internal("socket-bind", format!("bind {}: {err}", socket.display()))
    })?;
    let setup = (|| -> ServerResult<()> {
        chownat(
            rustix::fs::CWD,
            socket,
            Some(Uid::from_raw(euid)),
            Some(Gid::from_raw(group_id)),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|err| ServerError::internal("socket-chown", format!("chown socket: {err}")))?;
        chmod(socket, Mode::from_raw_mode(0o660))
            .map_err(|err| ServerError::internal("socket-chmod", format!("chmod socket: {err}")))?;
        Ok(())
    })();
    if let Err(err) = setup {
        drop(listener);
        let _ = std::fs::remove_file(socket);
        return Err(err);
    }
    Ok(listener)
}

/// Non-Unix stub for `listen_runtime`.
#[cfg(not(unix))]
pub fn listen_runtime(_socket: &Path, _group_id: u32) -> ServerResult<UnixListener> {
    Err(ServerError::new(
        axum::http::StatusCode::NOT_IMPLEMENTED,
        "unsupported-platform",
        sw_machined_drivers::UNSUPPORTED_LINUX_MSG,
    ))
}

/// Opens the native registry and host drivers on Linux and serves until `shutdown_rx` fires.
#[cfg(target_os = "linux")]
pub async fn serve(options: ServeOptions, shutdown_rx: oneshot::Receiver<()>) -> ServerResult<()> {
    use sw_machined_core::process::ExecRunner;

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let store = Arc::new(RegistryStore::open(&options.state_dir, clock)?);
    let runner = Arc::new(ExecRunner);
    let drivers = Arc::new(HostDrivers::native(&options.state_dir, runner));
    serve_with_drivers(
        store,
        drivers,
        options.socket,
        options.group_id,
        shutdown_rx,
    )
    .await
}

/// Non-Linux stub for `serve`.
#[cfg(not(target_os = "linux"))]
pub async fn serve(
    _options: ServeOptions,
    _shutdown_rx: oneshot::Receiver<()>,
) -> ServerResult<()> {
    let _ = (SystemClock, std::marker::PhantomData::<&dyn Clock>);
    Err(ServerError::new(
        axum::http::StatusCode::NOT_IMPLEMENTED,
        "unsupported-platform",
        sw_machined_drivers::UNSUPPORTED_LINUX_MSG,
    ))
}

/// Serves the Axum HTTP/1 API over a Unix socket using injected `store` and `drivers`.
///
/// Works on Linux and macOS for integration tests with `HostDrivers::fake()`.
pub async fn serve_with_drivers(
    store: Arc<RegistryStore>,
    drivers: Arc<HostDrivers>,
    socket: PathBuf,
    group_id: u32,
    shutdown_rx: oneshot::Receiver<()>,
) -> ServerResult<()> {
    let state_dir = store.state_dir().to_path_buf();
    let state = AppState::new(store, drivers, state_dir);
    state.recover_on_startup()?;

    let listener = listen_runtime(&socket, group_id)?;
    serve_listener(state, listener, socket, shutdown_rx).await
}

async fn serve_listener(
    state: AppState,
    listener: UnixListener,
    socket: PathBuf,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> ServerResult<()> {
    let router = build_router(state.clone());

    info!(
        socket = %socket.display(),
        protocol = PROTOCOL_VERSION,
        registry_schema = REGISTRY_SCHEMA,
        "runtime serving"
    );

    let mut tasks = JoinSet::new();
    let mut supervisor = JoinSet::new();

    {
        let sup_state = state.clone();
        supervisor.spawn(async move {
            let mut ticker = tokio::time::interval(SUPERVISOR_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                if sup_state.closing.load(Ordering::Acquire) {
                    break;
                }
                if let Err(err) = sup_state.reconcile_launches() {
                    warn!(error = %err, "supervisor launch reconcile failed");
                }
                if let Err(err) = sup_state.sync_broker_relays() {
                    warn!(error = %err, "supervisor broker relay sync failed");
                }
            }
        });
    }

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let peer_uid = stream.peer_cred().ok().map(|c| c.uid());
                        let svc = router.clone();
                        tasks.spawn(async move {
                            serve_connection(stream, peer_uid, svc).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "runtime accept error");
                        break;
                    }
                }
            }
        }
        while tasks.try_join_next().is_some() {}
    }

    state.closing.store(true, Ordering::Release);
    drop(listener);
    supervisor.abort_all();
    while supervisor.join_next().await.is_some() {}

    // Drain admitted in-flight handlers up to DRAIN_TIMEOUT before aborting remaining tasks.
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
        while state.in_flight.load(Ordering::Acquire) > 0 {
            state.drained.notified().await;
        }
    })
    .await;

    state.relays.close_all();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}

    info!("runtime stopped");
    Ok(())
}

async fn serve_connection(stream: UnixStream, peer_uid: Option<u32>, router: Router) {
    let io = TokioIo::new(stream);
    let mut svc = router;
    if let Some(uid) = peer_uid {
        svc = svc.layer(axum::Extension(PeerUid(uid)));
    }
    let hyper_svc = hyper_util::service::TowerToHyperService::new(svc);
    if let Err(err) = http1::Builder::new()
        .keep_alive(false)
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .serve_connection(io, hyper_svc)
        .with_upgrades()
        .await
    {
        let _ = err;
    }
}
