//! App-sandbox `0600` Unix domain socket forwarder over `iroh` `sw-client/1` QUIC bi-streams.
//!
//! Binds a private Unix domain socket (`0600`) inside a private (`0700`) parent directory so
//! unmodified `sw-client-core` (or Swift/Kotlin callers configured with a socket path) can talk
//! to remote `swd` over `iroh` without changing their HTTP/1.1 or SSE client stack.

use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iroh::endpoint::{RecvStream, SendStream, VarInt};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{UnixListener, UnixStream};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::endpoint::{BridgeInner, RemoteError};

/// Running `0600` Unix domain socket bridge forwarding local clients onto `sw-client/1` QUIC
/// bidirectional streams.
pub struct UnixSocketRemoteBridge {
    socket_path: PathBuf,
    stop_tx: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl std::fmt::Debug for UnixSocketRemoteBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnixSocketRemoteBridge")
            .field("socket_path", &self.socket_path)
            .finish_non_exhaustive()
    }
}

impl UnixSocketRemoteBridge {
    /// Creates the parent directory with mode `0700` if needed, binds `socket_path` with mode
    /// `0600`, and starts forwarding accepted Unix connections onto `sw-client/1` bi-streams.
    pub(crate) async fn bind(
        socket_path: &Path,
        inner: Arc<BridgeInner>,
        handle: Handle,
    ) -> Result<Self, RemoteError> {
        let Some(parent) = socket_path.parent() else {
            return Err(RemoteError::UnixBridge(format!(
                "socket path {} must have a parent directory",
                socket_path.display()
            )));
        };

        std::fs::create_dir_all(parent).map_err(|e| {
            RemoteError::UnixBridge(format!(
                "failed to create socket parent {}: {e}",
                parent.display()
            ))
        })?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            RemoteError::UnixBridge(format!(
                "failed to chmod 0700 parent {}: {e}",
                parent.display()
            ))
        })?;

        if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
            if meta.file_type().is_socket() {
                std::fs::remove_file(socket_path).map_err(|e| {
                    RemoteError::UnixBridge(format!(
                        "failed to remove stale socket {}: {e}",
                        socket_path.display()
                    ))
                })?;
            } else {
                return Err(RemoteError::UnixBridge(format!(
                    "refusing to overwrite non-socket path {}",
                    socket_path.display()
                )));
            }
        }

        let listener = UnixListener::bind(socket_path).map_err(|e| {
            RemoteError::UnixBridge(format!(
                "failed to bind Unix socket {}: {e}",
                socket_path.display()
            ))
        })?;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| {
                let _ = std::fs::remove_file(socket_path);
                RemoteError::UnixBridge(format!(
                    "failed to chmod 0600 socket {}: {e}",
                    socket_path.display()
                ))
            },
        )?;

        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        tasks.spawn_on(accept_loop(listener, inner, stop_rx), &handle);

        Ok(Self {
            socket_path: socket_path.to_path_buf(),
            stop_tx,
            tasks,
        })
    }

    /// The bound `0600` Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Gracefully stops accepting new connections, aborts active forwarded streams, and unlinks
    /// the socket file.
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for UnixSocketRemoteBridge {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.tasks.abort_all();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

async fn accept_loop(
    listener: UnixListener,
    inner: Arc<BridgeInner>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut active = JoinSet::new();
    let stop_template = stop_rx.clone();
    loop {
        tokio::select! {
            _ = stop_rx.wait_for(|s| *s) => break,
            accepted = listener.accept() => {
                let Ok((unix_stream, _)) = accepted else {
                    break;
                };
                let bridge = Arc::clone(&inner);
                let conn_stop = stop_template.clone();
                active.spawn(async move {
                    forward_unix_connection(unix_stream, bridge, conn_stop).await;
                });
            }
        }
        while active.try_join_next().is_some() {}
    }
    active.abort_all();
    while active.join_next().await.is_some() {}
}

async fn forward_unix_connection(
    unix_stream: UnixStream,
    inner: Arc<BridgeInner>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let timeout = inner.connect_timeout();
    let opened = tokio::select! {
        _ = stop_rx.wait_for(|s| *s) => return,
        res = inner.open_bi(timeout) => res,
    };
    let Ok((_conn, send, recv)) = opened else {
        return;
    };
    pump_bidirectional(unix_stream, send, recv, stop_rx).await;
}

async fn pump_bidirectional(
    unix_stream: UnixStream,
    mut send: SendStream,
    mut recv: RecvStream,
    mut stop_rx: watch::Receiver<bool>,
) {
    let (mut unix_read, mut unix_write) = unix_stream.into_split();

    let u2q = async {
        let res = tokio::io::copy(&mut unix_read, &mut send).await;
        let _ = send.finish();
        res
    };
    let q2u = async {
        let res = tokio::io::copy(&mut recv, &mut unix_write).await;
        let _ = unix_write.shutdown().await;
        res
    };

    tokio::select! {
        _ = stop_rx.wait_for(|s| *s) => {
            let _ = send.reset(VarInt::from_u32(0));
            let _ = recv.stop(VarInt::from_u32(0));
        }
        _ = async {
            let (_a, _b) = tokio::join!(u2q, q2u);
        } => {}
    }
}
