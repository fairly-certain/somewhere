//! The daemon's side of `deps.http` for the kind's process: HTTP/1 over a Unix socket, as
//! `forged`'s own client makes each exchange for a provider bundle.

use std::path::Path;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use sw_compute::{HttpRequest, HttpResponse, ProcessError, Transfer, UnixHttp};
use sw_kernel_types::EffectFuture;

/// The client.
#[derive(Debug, Default)]
pub(crate) struct UnixClient;

fn failed(socket: &Path, message: impl std::fmt::Display) -> ProcessError {
    ProcessError::Io {
        program: socket.display().to_string(),
        message: message.to_string(),
    }
}

async fn exchange(request: HttpRequest) -> Result<HttpResponse, ProcessError> {
    let socket = request.socket.clone();
    let stream = tokio::net::UnixStream::connect(&socket)
        .await
        .map_err(|e| failed(&socket, e))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| failed(&socket, e))?;
    let mut driver = tokio::task::JoinSet::new();
    driver.spawn(async move {
        let _ = connection.await;
    });
    let body = match &request.transfer {
        Transfer::Upload(from) => tokio::fs::read(from)
            .await
            .map_err(|e| failed(&socket, e))?,
        Transfer::UploadRange { path, offset, len } => {
            use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
            let mut file = tokio::fs::File::open(path)
                .await
                .map_err(|e| failed(&socket, e))?;
            let end = offset
                .checked_add(*len)
                .ok_or_else(|| failed(&socket, "upload range overflow"))?;
            let size = file.metadata().await.map_err(|e| failed(&socket, e))?.len();
            if end > size {
                return Err(failed(&socket, "upload range past EOF"));
            }
            file.seek(std::io::SeekFrom::Start(*offset))
                .await
                .map_err(|e| failed(&socket, e))?;
            let mut buf = vec![0u8; usize::try_from(*len).unwrap_or(usize::MAX)];
            file.read_exact(&mut buf)
                .await
                .map_err(|e| failed(&socket, e))?;
            buf
        }
        _ => request.body.clone().unwrap_or_default(),
    };
    let mut builder = hyper::Request::builder()
        .method(request.method.as_str())
        .uri(request.path.as_str())
        .header("host", "localhost");
    if request.body.is_some()
        || matches!(
            request.transfer,
            Transfer::Upload(_) | Transfer::UploadRange { .. }
        )
    {
        builder = builder.header("content-type", "application/json");
    }
    for (name, value) in &request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let sent = builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| failed(&socket, e))?;
    let answer = sender
        .send_request(sent)
        .await
        .map_err(|e| failed(&socket, e))?;
    let status = answer.status().as_u16();
    let headers = answer
        .headers()
        .iter()
        .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let download = match &request.transfer {
        Transfer::Download(into) if (200..300).contains(&status) => Some((into.clone(), None)),
        Transfer::DownloadBounded {
            path, max_bytes, ..
        } if (200..300).contains(&status) => Some((path.clone(), *max_bytes)),
        _ => None,
    };
    let limit = match &download {
        Some((_, Some(max))) => usize::try_from(*max).unwrap_or(usize::MAX),
        Some((_, None)) => usize::MAX,
        None => request.limit,
    };
    let bytes = Limited::new(answer.into_body(), limit)
        .collect()
        .await
        .map_err(|e| failed(&socket, e))?
        .to_bytes()
        .to_vec();
    let body = match download {
        Some((into, _)) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(files): the conformance client saves an export"
            )]
            tokio::fs::write(&into, &bytes)
                .await
                .map_err(|e| failed(&socket, e))?;
            Vec::new()
        }
        None => bytes,
    };
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

impl UnixHttp for UnixClient {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let timeout = std::time::Duration::try_from(request.timeout)
            .unwrap_or(std::time::Duration::from_secs(30));
        let program = request.socket.display().to_string();
        let span = request.timeout;
        Box::pin(async move {
            tokio::time::timeout(timeout, exchange(request))
                .await
                .map_err(|_| ProcessError::Timeout {
                    program,
                    timeout: span,
                })?
        })
    }
}
