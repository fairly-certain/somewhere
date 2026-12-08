//! HTTP/1.1 and streaming client helpers over an `iroh` QUIC [`Connection`].

use axum::http::{HeaderMap, Request, Response, StatusCode};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use iroh::endpoint::Connection;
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
