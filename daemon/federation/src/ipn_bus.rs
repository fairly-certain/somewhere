//! `GET /localapi/v0/watch-ipn-bus`: `tailscaled`'s notifications as one JSON object per
//! line, for as long as the connection stays open. The connect, the handshake and the
//! answer's head are held to the LocalAPI's timeout; the body then streams without one.
//!
//! The mask asks for the current state at once, so `tailscaled` answers the head without
//! waiting for a change, and for every private key zeroed, so none crosses the bus. The
//! notifications are decoded leniently: only whether a member that moves the listener is
//! present matters, never its shape.

use http_body_util::{BodyExt as _, Limited};
use hyper::body::Incoming;
use serde::Deserialize;
use tokio::task::JoinSet;

use super::{LIMIT, LocalApi, LocalApiError, TIMEOUT, status_error};

/// The bus's path.
const PATH: &str = "/localapi/v0/watch-ipn-bus";
/// `NotifyInitialState`: the first notification carries the current state, at once.
const NOTIFY_INITIAL_STATE: u32 = 1 << 1;
/// `NotifyNoPrivateKeys`: private keys in a notification are zeroed.
const NOTIFY_NO_PRIVATE_KEYS: u32 = 1 << 4;

/// One notification from the bus, read leniently: a member that is missing or null is
/// `None`, and members this build does not know are ignored.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct IpnBusEvent {
    /// The backend state changed.
    pub state: Option<serde_json::Value>,
    /// The network map changed: this node's name or addresses may have.
    pub net_map: Option<serde_json::Value>,
    /// The preferences changed.
    pub prefs: Option<serde_json::Value>,
    /// The health warnings changed.
    pub health: Option<serde_json::Value>,
    /// `tailscaled` reports an error.
    pub err_message: Option<String>,
    /// `tailscaled`'s version, sent with the first notification.
    pub version: Option<String>,
}

impl IpnBusEvent {
    /// Whether the notification may change what the listener serves, so the status is worth
    /// reading again.
    pub fn is_relevant(&self) -> bool {
        self.state.is_some()
            || self.net_map.is_some()
            || self.prefs.is_some()
            || self.health.is_some()
            || self.err_message.is_some()
    }
}

/// An open `watch-ipn-bus` answer. Dropping it aborts the task that drives its connection,
/// which closes the connection.
#[derive(Debug)]
pub struct IpnBusStream {
    body: Incoming,
    /// The bytes after the last whole line, and how far they have been searched for `\n`.
    line: Vec<u8>,
    searched: usize,
    ended: bool,
    endpoint: String,
    _driver: JoinSet<()>,
}

impl LocalApi {
    /// Opens `tailscaled`'s notification bus.
    pub async fn watch_ipn_bus(&self) -> Result<IpnBusStream, LocalApiError> {
        let path = format!(
            "{PATH}?mask={}",
            NOTIFY_INITIAL_STATE | NOTIFY_NO_PRIVATE_KEYS
        );
        let opened = async {
            let (response, driver) = self.send(&path).await?;
            let status = response.status().as_u16();
            if status != 200 {
                let body = Limited::new(response.into_body(), LIMIT)
                    .collect()
                    .await
                    .map(|b| b.to_bytes().to_vec())
                    .unwrap_or_default();
                return Err(status_error(status, &path, &body));
            }
            Ok(IpnBusStream {
                body: response.into_body(),
                line: Vec::new(),
                searched: 0,
                ended: false,
                endpoint: self.endpoint.to_string(),
                _driver: driver,
            })
        };
        match tokio::time::timeout(TIMEOUT, opened).await {
            Ok(opened) => opened,
            Err(_) => Err(LocalApiError::Timeout(TIMEOUT)),
        }
    }
}

impl IpnBusStream {
    /// The next notification; `None` once `tailscaled` ends the answer. A line longer than
    /// the LocalAPI's answer limit is refused rather than held. Cancel-safe: bytes read are
    /// kept for the next call.
    pub async fn next_event(&mut self) -> Result<Option<IpnBusEvent>, LocalApiError> {
        loop {
            if let Some(at) = self.line[self.searched..].iter().position(|b| *b == b'\n') {
                let end = self.searched + at;
                let line: Vec<u8> = self.line.drain(..=end).collect();
                self.searched = 0;
                if let Some(event) = parse(&line[..end])? {
                    return Ok(Some(event));
                }
                continue;
            }
            self.searched = self.line.len();
            if self.line.len() > LIMIT {
                return Err(too_long());
            }
            if self.ended {
                let rest = std::mem::take(&mut self.line);
                self.searched = 0;
                return parse(&rest);
            }
            match self.body.frame().await {
                None => self.ended = true,
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.line.extend_from_slice(&data);
                    }
                }
                Some(Err(e)) => {
                    return Err(LocalApiError::Unreachable {
                        endpoint: self.endpoint.clone(),
                        message: format!("{PATH}: {e}"),
                    });
                }
            }
        }
    }
}

fn too_long() -> LocalApiError {
    LocalApiError::Decode {
        path: PATH.into(),
        message: format!("a notification runs past {LIMIT} bytes without a line's end"),
    }
}

/// One line as a notification; `None` for a blank line.
fn parse(line: &[u8]) -> Result<Option<IpnBusEvent>, LocalApiError> {
    if line.len() > LIMIT {
        return Err(too_long());
    }
    let line = line.trim_ascii();
    if line.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice(line)
        .map(Some)
        .map_err(|e| LocalApiError::Decode {
            path: PATH.into(),
            message: e.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::localapi::Endpoint;
    use base64::Engine as _;
    use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
    use tokio::sync::oneshot;

    /// Reads a request's head.
    async fn head<S: AsyncRead + Unpin>(stream: &mut S) -> String {
        let mut seen = Vec::new();
        let mut buffer = [0u8; 4096];
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buffer).await.unwrap();
            assert!(n > 0, "the client closed before its request's end");
            seen.extend_from_slice(&buffer[..n]);
        }
        String::from_utf8_lossy(&seen).into_owned()
    }

    async fn chunk<S: AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) {
        let mut out = format!("{:x}\r\n", data.len()).into_bytes();
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
        stream.write_all(&out).await.unwrap();
        stream.flush().await.unwrap();
    }

    const STREAMING: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";

    /// Notifications split across chunks, a blank line, a null member and a last line with
    /// no `\n`, then a clean end. The second chunk waits until the client has read the first
    /// event, so the object split across them is assembled from two reads.
    async fn script<S: AsyncRead + AsyncWrite + Unpin>(
        mut stream: S,
        read_first: oneshot::Receiver<()>,
    ) {
        stream.write_all(STREAMING).await.unwrap();
        chunk(&mut stream, b"{\"Version\":\"1.90.0\"}\n{\"Sta").await;
        read_first.await.unwrap();
        chunk(
            &mut stream,
            b"te\":6,\"Unknown\":[1]}\n\n{\"NetMap\":{\"Peers\":[]}}\n",
        )
        .await;
        chunk(
            &mut stream,
            b"{\"Prefs\":null,\"State\":null}\r\n{\"Health\":{}}\n",
        )
        .await;
        chunk(&mut stream, b"{\"ErrMessage\":\"boom\"}").await;
        stream.write_all(b"0\r\n\r\n").await.unwrap();
    }

    async fn read_script(api: &LocalApi, read_first: oneshot::Sender<()>) {
        let mut bus = api.watch_ipn_bus().await.unwrap();
        let first = bus.next_event().await.unwrap().unwrap();
        assert_eq!(first.version.as_deref(), Some("1.90.0"));
        assert!(!first.is_relevant());
        read_first.send(()).unwrap();
        let state = bus.next_event().await.unwrap().unwrap();
        assert_eq!(state.state, Some(serde_json::json!(6)));
        assert!(state.is_relevant());
        let net_map = bus.next_event().await.unwrap().unwrap();
        assert!(net_map.net_map.is_some() && net_map.is_relevant());
        let nulls = bus.next_event().await.unwrap().unwrap();
        assert_eq!(nulls, IpnBusEvent::default());
        assert!(!nulls.is_relevant());
        let health = bus.next_event().await.unwrap().unwrap();
        assert!(health.health.is_some() && health.is_relevant());
        let error = bus.next_event().await.unwrap().unwrap();
        assert_eq!(error.err_message.as_deref(), Some("boom"));
        assert!(error.is_relevant());
        assert_eq!(bus.next_event().await.unwrap(), None);
        assert_eq!(bus.next_event().await.unwrap(), None);
    }

    #[tokio::test]
    async fn ipn_bus_streams_over_the_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("tailscaled.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = head(&mut stream).await;
            assert!(
                request.starts_with("GET /localapi/v0/watch-ipn-bus?mask=18 "),
                "{request}"
            );
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("host: local-tailscaled.sock")
            );
            assert!(!request.to_ascii_lowercase().contains("authorization"));
            script(stream, rx).await;
        });
        read_script(&LocalApi::new(Endpoint::Socket(socket)), tx).await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ipn_bus_streams_over_the_macos_port_with_its_proof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = head(&mut stream).await.to_ascii_lowercase();
            let proof = base64::engine::general_purpose::STANDARD.encode(":proof-for-a-test");
            assert!(
                request.contains(&format!(
                    "authorization: basic {}",
                    proof.to_ascii_lowercase()
                )),
                "{request}"
            );
            assert!(request.contains("host: local-tailscaled.sock"));
            script(stream, rx).await;
        });
        let api = LocalApi::new(Endpoint::Tcp {
            port,
            token: "proof-for-a-test".into(),
        });
        read_script(&api, tx).await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ipn_bus_refusals_and_oversized_lines_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("tailscaled.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut refused, _) = listener.accept().await.unwrap();
            head(&mut refused).await;
            refused
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 15\r\n\r\naccess denied\r\n")
                .await
                .unwrap();
            let (mut long, _) = listener.accept().await.unwrap();
            head(&mut long).await;
            long.write_all(STREAMING).await.unwrap();
            let mib = vec![b'a'; 1 << 20];
            for _ in 0..5 {
                // The client stops reading once the line passes the limit.
                let mut out = format!("{:x}\r\n", mib.len()).into_bytes();
                out.extend_from_slice(&mib);
                out.extend_from_slice(b"\r\n");
                if long.write_all(&out).await.is_err() {
                    return;
                }
            }
            let _ = long.write_all(b"\n0\r\n\r\n").await;
        });
        let api = LocalApi::new(Endpoint::Socket(socket));
        match api.watch_ipn_bus().await.unwrap_err() {
            LocalApiError::Status { status, path, body } => {
                assert_eq!(status, 403);
                assert_eq!(path, "/localapi/v0/watch-ipn-bus");
                assert_eq!(body, "access denied");
            }
            other => panic!("{other}"),
        }
        let mut bus = api.watch_ipn_bus().await.unwrap();
        let error = bus.next_event().await.unwrap_err();
        assert!(matches!(error, LocalApiError::Decode { .. }), "{error}");
        drop(bus);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ipn_bus_dropping_the_stream_closes_its_connection() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("tailscaled.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (opened_tx, opened_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            head(&mut stream).await;
            stream.write_all(STREAMING).await.unwrap();
            chunk(&mut stream, b"{\"State\":2}\n").await;
            opened_tx.send(()).unwrap();
            // Nothing more is written: the read ends only when the client closes.
            let mut buffer = [0u8; 64];
            stream.read(&mut buffer).await.unwrap()
        });
        let api = LocalApi::new(Endpoint::Socket(socket));
        let mut bus = api.watch_ipn_bus().await.unwrap();
        assert!(bus.next_event().await.unwrap().unwrap().is_relevant());
        opened_rx.await.unwrap();
        drop(bus);
        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): local Unix socket EOF after drop(bus)
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("the connection closes once the stream is dropped")
            .unwrap();
        assert_eq!(read, 0);
        let gone = LocalApi::new(Endpoint::Socket(dir.path().join("none.sock")));
        assert!(matches!(
            gone.watch_ipn_bus().await,
            Err(LocalApiError::Unreachable { .. })
        ));
    }
}
