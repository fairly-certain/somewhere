//! Bounded idle HTTP/1.1 keep-alive connection pool for Unix domain sockets, with global and
//! per-socket caps, monotonic idle TTL expiry, and `(dev, ino)` socket identity checks.

use std::collections::{HashMap, VecDeque};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use sw_compute::{Clock as _, SystemClock};
use tokio::net::UnixStream;

/// Maximum idle HTTP/1.1 keep-alive connections cached per Unix socket path.
const MAX_IDLE_PER_SOCKET: usize = 8;

/// Maximum idle HTTP/1.1 keep-alive connections cached across all Unix socket paths.
const MAX_IDLE_TOTAL: usize = 32;

/// Maximum time an idle HTTP/1.1 keep-alive connection may sit in the pool before expiring.
const IDLE_TTL: Duration = Duration::from_secs(30);

pub(super) type HttpBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;
pub(super) type HttpSender = hyper::client::conn::http1::SendRequest<HttpBody>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SocketId {
    dev: u64,
    ino: u64,
}

fn socket_id(socket: &Path) -> Option<SocketId> {
    let meta = std::fs::metadata(socket).ok()?;
    Some(SocketId {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

fn monotonic_now() -> Duration {
    SystemClock.awake()
}

pub(super) fn is_idempotent_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD")
}

pub(super) fn wants_close(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("connection")
            && v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("close"))
    })
}

pub(super) struct PooledConn {
    pub(super) sender: HttpSender,
    driver: tokio::task::AbortHandle,
    socket_id: Option<SocketId>,
    idle_since: Duration,
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

pub(super) fn conn_pool() -> &'static std::sync::Mutex<HashMap<PathBuf, VecDeque<PooledConn>>> {
    static POOL: OnceLock<std::sync::Mutex<HashMap<PathBuf, VecDeque<PooledConn>>>> =
        OnceLock::new();
    POOL.get_or_init(Default::default)
}

fn prune_stale(guard: &mut HashMap<PathBuf, VecDeque<PooledConn>>, now: Duration) {
    guard.retain(|_, queue| {
        queue.retain(|conn| {
            !conn.sender.is_closed() && now.saturating_sub(conn.idle_since) < IDLE_TTL
        });
        !queue.is_empty()
    });
}

fn evict_oldest_total(guard: &mut HashMap<PathBuf, VecDeque<PooledConn>>) {
    let mut total: usize = guard.values().map(VecDeque::len).sum();
    while total >= MAX_IDLE_TOTAL {
        let oldest_key = guard
            .iter()
            .filter_map(|(k, q)| q.front().map(|c| (k, c.idle_since)))
            .min_by_key(|(_, ts)| *ts)
            .map(|(k, _)| k.clone());
        let Some(key) = oldest_key else {
            break;
        };
        if let Some(queue) = guard.get_mut(&key) {
            if queue.pop_front().is_some() {
                total = total.saturating_sub(1);
            }
            if queue.is_empty() {
                guard.remove(&key);
            }
        } else {
            break;
        }
    }
}

pub(super) fn checkout_conn(socket: &Path) -> Option<PooledConn> {
    let current_id = socket_id(socket);
    let now = monotonic_now();
    let mut guard = conn_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut chosen = None;
    let mut remove_key = false;
    if let Some(queue) = guard.get_mut(socket) {
        while let Some(conn) = queue.pop_back() {
            let fresh = now.saturating_sub(conn.idle_since) < IDLE_TTL;
            let same_socket = current_id.is_some() && conn.socket_id == current_id;
            if !same_socket {
                // The socket path was removed or rebound to a different inode; drop all pooled
                // connections for this path so none talk to an obsolete listener.
                queue.clear();
                remove_key = true;
                break;
            }
            if fresh && !conn.sender.is_closed() {
                chosen = Some(conn);
                break;
            }
        }
        if queue.is_empty() {
            remove_key = true;
        }
    }
    if remove_key {
        guard.remove(socket);
    }
    chosen
}

pub(super) fn checkin_conn(socket: &Path, mut conn: PooledConn) {
    if conn.sender.is_closed() {
        return;
    }
    let Some(expected) = conn.socket_id else {
        return;
    };
    // No stat here: checkout validates the path's current `(dev, ino)` against the
    // connection's recorded id, so a socket rebound before check-in is still discarded
    // before reuse.
    let now = monotonic_now();
    conn.idle_since = now;
    let mut guard = conn_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    prune_stale(&mut guard, now);
    if let Some(queue) = guard.get_mut(socket)
        && queue
            .iter()
            .any(|existing| existing.socket_id != Some(expected))
    {
        guard.remove(socket);
    }
    evict_oldest_total(&mut guard);
    let queue = guard.entry(socket.to_path_buf()).or_default();
    while queue.len() >= MAX_IDLE_PER_SOCKET {
        queue.pop_front();
    }
    queue.push_back(conn);
}

pub(super) async fn dial_conn(socket: &Path) -> Result<PooledConn, std::io::Error> {
    // Compare the socket's identity before and after connecting. If the path was rebound
    // during connect, the connection belongs to the old listener, so leave its id unset and
    // never pool it under the new inode.
    let pre_connect = socket_id(socket);
    let stream = UnixStream::connect(socket).await?;
    let post_connect = socket_id(socket);
    let socket_id = if pre_connect.is_some() && pre_connect == post_connect {
        pre_connect
    } else {
        None
    };
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(std::io::Error::other)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(spawn): HTTP/1.1 keep-alive connection driver owned and aborted by PooledConn"
    )]
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    })
    .abort_handle();
    Ok(PooledConn {
        sender,
        driver,
        socket_id,
        idle_since: monotonic_now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pooled_connection_is_rejected_after_socket_rebind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("pool.sock");
        let listener = tokio::net::UnixListener::bind(&sock).expect("bind");
        let conn = dial_conn(&sock).await.expect("dial");
        assert_eq!(conn.socket_id, socket_id(&sock));
        checkin_conn(&sock, conn);
        let conn = checkout_conn(&sock).expect("matching socket identity reuses pooled conn");
        checkin_conn(&sock, conn);

        drop(listener);
        std::fs::remove_file(&sock).expect("unlink");
        let _listener2 = tokio::net::UnixListener::bind(&sock).expect("rebind");
        assert!(
            checkout_conn(&sock).is_none(),
            "rebound socket must invalidate pooled conn"
        );
    }
}
