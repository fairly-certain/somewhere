//! HTTP/1.1, streaming, and `Upgrade` client helpers over an `iroh` QUIC [`Connection`].

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::http::{HeaderMap, Request, Response, StatusCode};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use iroh::endpoint::Connection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinSet;

use crate::io::QuicBiStream;

/// Errors returned by HTTP/1.1 client calls over an `iroh` QUIC stream.
#[derive(Debug, thiserror::Error)]
pub enum ClientStreamError {
    #[error("failed to open QUIC bi-stream: {0}")]
    StreamOpen(String),
    #[error("HTTP/1.1 handshake over QUIC stream failed: {0}")]
    Handshake(String),
    #[error("HTTP/1.1 request over QUIC stream failed: {0}")]
    Request(String),
    #[error("failed to read HTTP/1.1 response body: {0}")]
    Body(String),
    #[error("HTTP/1.1 upgrade failed: {0}")]
    Upgrade(String),
    #[error("HTTP/1.1 upgrade refused ({status} {reason}): {message}")]
    UpgradeRefused {
        status: u16,
        reason: String,
        message: String,
    },
}

/// Streaming HTTP/1.1 response over an `iroh` QUIC bi-stream paired with its owned connection
/// driver task (aborted cleanly when dropped).
#[derive(Debug)]
pub struct QuicHttpStream {
    response: Response<Incoming>,
    _driver: JoinSet<()>,
}

impl QuicHttpStream {
    /// HTTP status code of the response.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.response.status()
    }

    /// Response headers.
    #[must_use]
    pub fn headers(&self) -> &HeaderMap {
        self.response.headers()
    }

    /// Reads the next HTTP body frame (returns `None` on clean EOF).
    pub async fn next_frame(&mut self) -> Option<Result<hyper::body::Frame<Bytes>, hyper::Error>> {
        self.response.body_mut().frame().await
    }

    /// Consumes the stream and returns its unread response body as an [`AsyncRead`] adapter
    /// (preserving the Hyper connection driver task for the lifetime of the reader).
    #[must_use]
    pub fn into_body_reader(self) -> impl AsyncRead + Send + Unpin {
        QuicBodyReader {
            stream: self,
            pending: Bytes::new(),
        }
    }

    /// Consumes the stream and collects its entire response body into [`Bytes`].
    pub async fn collect_bytes(self) -> Result<Response<Bytes>, ClientStreamError> {
        let (parts, body) = self.response.into_parts();
        let collected = body
            .collect()
            .await
            .map_err(|e| ClientStreamError::Body(e.to_string()))?
            .to_bytes();
        Ok(Response::from_parts(parts, collected))
    }
}

struct QuicBodyReader {
    stream: QuicHttpStream,
    pending: Bytes,
}

impl AsyncRead for QuicBodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        use hyper::body::Body as _;

        loop {
            if !self.pending.is_empty() {
                let take = self.pending.len().min(buf.remaining());
                buf.put_slice(&self.pending.split_to(take));
                return Poll::Ready(Ok(()));
            }
            match Pin::new(self.stream.response.body_mut()).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        self.pending = data;
                    }
                }
            }
        }
    }
}

/// Full-duplex raw byte stream obtained after an HTTP/1.1 `101 Switching Protocols` upgrade on
/// an `iroh` QUIC bi-stream, paired with its owned Hyper connection driver task.
pub struct UpgradedQuicStream {
    inner: TokioIo<Upgraded>,
    _driver: JoinSet<()>,
}

impl std::fmt::Debug for UpgradedQuicStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradedQuicStream").finish_non_exhaustive()
    }
}

impl AsyncRead for UpgradedQuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for UpgradedQuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Sends a single HTTP/1.1 request over a fresh QUIC bi-stream on `conn` and collects its
/// full response body.
pub async fn send_http_request(
    conn: &Connection,
    request: Request<Bytes>,
) -> Result<Response<Bytes>, ClientStreamError> {
    let stream = open_http_stream(conn, request).await?;
    stream.collect_bytes().await
}

/// Sends an HTTP/1.1 request over a fresh QUIC bi-stream on `conn` and returns the streaming
/// response (suitable for SSE `/v1/events` or large streamed bodies).
pub async fn open_http_stream(
    conn: &Connection,
    request: Request<Bytes>,
) -> Result<QuicHttpStream, ClientStreamError> {
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| ClientStreamError::StreamOpen(e.to_string()))?;
    let io = TokioIo::new(QuicBiStream::new(send, recv));
    let (mut sender, conn_driver) = http1::handshake(io)
        .await
        .map_err(|e| ClientStreamError::Handshake(e.to_string()))?;
    let mut driver = JoinSet::new();
    driver.spawn(async move {
        let _ = conn_driver.await;
    });
    let (parts, body) = request.into_parts();
    let req = Request::from_parts(parts, Full::new(body));
    let response = sender
        .send_request(req)
        .await
        .map_err(|e| ClientStreamError::Request(e.to_string()))?;
    Ok(QuicHttpStream {
        response,
        _driver: driver,
    })
}

/// Opens a fresh QUIC bi-stream on `conn`, sends an HTTP/1.1 upgrade request (such as
/// `GET /v1/peers/tunnel` with `Upgrade: sw-tcp`), verifies `101 Switching Protocols`, and
/// returns the upgraded full-duplex stream.
pub async fn open_upgrade_stream(
    conn: &Connection,
    request: Request<Bytes>,
) -> Result<UpgradedQuicStream, ClientStreamError> {
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| ClientStreamError::StreamOpen(e.to_string()))?;
    let io = TokioIo::new(QuicBiStream::new(send, recv));
    let (mut sender, conn_driver) = http1::handshake(io)
        .await
        .map_err(|e| ClientStreamError::Handshake(e.to_string()))?;
    let mut driver = JoinSet::new();
    driver.spawn(async move {
        let _ = conn_driver.with_upgrades().await;
    });
    let (parts, body) = request.into_parts();
    let req = Request::from_parts(parts, Full::new(body));
    let response = sender
        .send_request(req)
        .await
        .map_err(|e| ClientStreamError::Request(e.to_string()))?;
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        let status = response.status().as_u16();
        let (reason, message) = match response.into_body().collect().await {
            Ok(collected) => parse_refusal_json(&collected.to_bytes()),
            Err(_) => (String::new(), String::new()),
        };
        return Err(ClientStreamError::UpgradeRefused {
            status,
            reason,
            message,
        });
    }
    let upgraded = hyper::upgrade::on(response)
        .await
        .map_err(|e| ClientStreamError::Upgrade(e.to_string()))?;
    Ok(UpgradedQuicStream {
        inner: TokioIo::new(upgraded),
        _driver: driver,
    })
}

fn parse_refusal_json(bytes: &[u8]) -> (String, String) {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return (String::new(), String::new());
    };
    let reason = val
        .pointer("/error/reason")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let message = val
        .pointer("/error/message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    (reason, message)
}
