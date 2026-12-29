//! Local HTTPS test cloud (`sw-testcloud`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod api;
mod sha256;
pub mod state;
pub mod tls;
mod writes;

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use sw_tools_core::atomic::{ensure_dir, write_atomic};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

pub use crate::api::{router, router_with_cancel};
pub use crate::state::{Capture, Cloud, Failure, Machine, Operation, State};
pub use crate::tls::{ensure_tls, ensure_token};

/// Error returned by `sw-testcloud`.
#[derive(Debug, thiserror::Error)]
pub enum TestCloudError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// Server, TLS, or CLI error.
    #[error("{0}")]
    Message(String),
}

/// Parsed CLI options for `sw-testcloud`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    /// Directory holding `ca.pem`, `server.pem`, `server.key`, `token`, `address`, and `state.json`.
    pub dir: PathBuf,
    /// Listen address (`127.0.0.1:0` by default).
    pub addr: String,
}

/// Parses Go-compatible `--dir`/`-dir` and `--addr`/`-addr` flags.
pub fn parse_args(args: &[String]) -> Result<CliOptions, TestCloudError> {
    let mut dir: Option<String> = None;
    let mut addr = "127.0.0.1:0".to_owned();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--help" || arg == "-help" || arg == "-h" {
            return Err(TestCloudError::Message(
                "usage: sw-testcloud --dir <directory> [--addr 127.0.0.1:0]".to_owned(),
            ));
        }
        if let Some(val) = arg
            .strip_prefix("--dir=")
            .or_else(|| arg.strip_prefix("-dir="))
        {
            dir = Some(val.to_owned());
        } else if arg == "--dir" || arg == "-dir" {
            let next = args
                .get(i + 1)
                .ok_or_else(|| TestCloudError::Message("--dir needs a value".to_owned()))?;
            dir = Some(next.clone());
            i += 1;
        } else if let Some(val) = arg
            .strip_prefix("--addr=")
            .or_else(|| arg.strip_prefix("-addr="))
        {
            addr = val.to_owned();
        } else if arg == "--addr" || arg == "-addr" {
            let next = args
                .get(i + 1)
                .ok_or_else(|| TestCloudError::Message("--addr needs a value".to_owned()))?;
            addr = next.clone();
            i += 1;
        } else {
            return Err(TestCloudError::Message(format!("unknown flag: {arg}")));
        }
        i += 1;
    }
    let dir = dir
        .filter(|d| !d.is_empty())
        .ok_or_else(|| TestCloudError::Message("--dir is required".to_owned()))?;
    Ok(CliOptions {
        dir: PathBuf::from(dir),
        addr,
    })
}

/// Runs the `sw-testcloud` CLI entrypoint.
pub fn run_cli(
    args: &[String],
    _out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, TestCloudError> {
    let opts = parse_args(args)?;
    ensure_dir(&opts.dir, 0o700)?;
    let tls_config = ensure_tls(&opts.dir)
        .map_err(|e| TestCloudError::Message(format!("the certificates: {e}")))?;
    let token =
        ensure_token(&opts.dir).map_err(|e| TestCloudError::Message(format!("the token: {e}")))?;
    let cloud = Cloud::open(
        opts.dir.join("state.json"),
        opts.dir.join("machines"),
        token,
    )?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| TestCloudError::Message(format!("build tokio runtime: {e}")))?;

    let listener = runtime.block_on(async {
        TcpListener::bind(&opts.addr)
            .await
            .map_err(|e| TestCloudError::Message(format!("listen {}: {e}", opts.addr)))
    })?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| TestCloudError::Message(format!("local_addr: {e}")))?;
    write_atomic(
        &opts.dir.join("address"),
        format!("{local_addr}\n").as_bytes(),
        0o600,
        0o700,
    )?;
    let _ = writeln!(err, "sw-testcloud: serving https://{local_addr}");
    let _ = err.flush();

    runtime.block_on(async move {
        let (tx, rx) = oneshot::channel::<()>();
        let mut signal_tasks = JoinSet::new();
        signal_tasks.spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = tx.send(());
        });
        let shutdown_cancel = Arc::new(AtomicBool::new(false));
        let app = api::router_with_cancel(cloud, Arc::clone(&shutdown_cancel));
        let serve_res =
            serve_listener_with_cancel(listener, tls_config, app, rx, shutdown_cancel).await;
        signal_tasks.abort_all();
        while signal_tasks.join_next().await.is_some() {}
        serve_res
    })?;

    Ok(0)
}

/// Serves `app` over TLS on `listener` until `shutdown` resolves, owning every connection task
/// in a [`JoinSet`].
pub async fn serve_listener(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    app: Router,
    shutdown: oneshot::Receiver<()>,
) -> Result<(), TestCloudError> {
    serve_listener_with_cancel(
        listener,
        tls_config,
        app,
        shutdown,
        Arc::new(AtomicBool::new(false)),
    )
    .await
}

/// Serves `app` over TLS on `listener` until `shutdown` resolves, flipping `shutdown_cancel`
/// so in-flight subprocess commands terminate promptly during drain.
pub async fn serve_listener_with_cancel(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    app: Router,
    mut shutdown: oneshot::Receiver<()>,
    shutdown_cancel: Arc<AtomicBool>,
) -> Result<(), TestCloudError> {
    let acceptor = TlsAcceptor::from(tls_config);
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let mut conns = JoinSet::new();

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            done = conns.join_next(), if !conns.is_empty() => {
                let _ = done;
            }
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => return Err(TestCloudError::Message(format!("accept: {e}"))),
                };
                let acceptor = acceptor.clone();
                let service = TowerToHyperService::new(app.clone());
                let mut conn_shutdown = drain_rx.clone();
                conns.spawn(async move {
                    let handshake = tokio::time::timeout(
                        Duration::from_secs(10),
                        acceptor.accept(stream),
                    ).await;
                    let Ok(Ok(tls_stream)) = handshake else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let conn = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .serve_connection(io, service);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = conn_shutdown.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(Duration::from_secs(5), conn.as_mut()).await;
                        }
                    }
                });
            }
        }
    }

    shutdown_cancel.store(true, Ordering::Release);
    let _ = drain_tx.send(true);
    let drain = tokio::time::timeout(Duration::from_secs(5), async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    if drain.is_err() {
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    }
    Ok(())
}

/// Binds `addr`, writes `dir/address`, returns the bound [`SocketAddr`], and runs the HTTPS server.
pub async fn bind_and_serve(
    dir: &std::path::Path,
    addr: &str,
    tls_config: Arc<ServerConfig>,
    app: Router,
    shutdown: oneshot::Receiver<()>,
) -> Result<
    (
        SocketAddr,
        impl std::future::Future<Output = Result<(), TestCloudError>> + use<>,
    ),
    TestCloudError,
> {
    bind_and_serve_with_cancel(
        dir,
        addr,
        tls_config,
        app,
        shutdown,
        Arc::new(AtomicBool::new(false)),
    )
    .await
}

/// Binds `addr`, writes `dir/address`, returns the bound [`SocketAddr`], and runs the HTTPS
/// server with a shared `shutdown_cancel` flag.
pub async fn bind_and_serve_with_cancel(
    dir: &std::path::Path,
    addr: &str,
    tls_config: Arc<ServerConfig>,
    app: Router,
    shutdown: oneshot::Receiver<()>,
    shutdown_cancel: Arc<AtomicBool>,
) -> Result<
    (
        SocketAddr,
        impl std::future::Future<Output = Result<(), TestCloudError>> + use<>,
    ),
    TestCloudError,
> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| TestCloudError::Message(format!("listen {addr}: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| TestCloudError::Message(format!("local_addr: {e}")))?;
    write_atomic(
        &dir.join("address"),
        format!("{local_addr}\n").as_bytes(),
        0o600,
        0o700,
    )?;
    Ok((
        local_addr,
        serve_listener_with_cancel(listener, tls_config, app, shutdown, shutdown_cancel),
    ))
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            match sigterm.as_mut() {
                Some(s) => { let _ = s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_lifecycle;
