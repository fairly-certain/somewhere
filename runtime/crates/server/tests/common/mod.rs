//! Shared integration-test harness and async Unix-socket `sw_compute::UnixHttp` adapter.

#![allow(dead_code, unreachable_pub)]

use std::future::Future;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sw_compute::{Clock, HttpRequest, HttpResponse, ProcessError, SystemClock, UnixHttp};
use sw_machined_core::fs::sha256_hex;
use sw_machined_core::protocol::{PROTOCOL_HEADER, PROTOCOL_VERSION};
use sw_machined_core::wire::ArtifactDescription;
use sw_machined_drivers::HostDrivers;
use sw_machined_server::RuntimeServer;
use sw_machined_store::RegistryStore;
use sw_provider_firecracker::wire::{
    ApiError, ApplicationBaseHead, CaptureRequest, CaptureRestore, ChannelRequest, CloneRequest,
    DestroyRequest, GenerationClone, LaunchAttempt, LaunchPage, MachineCapture,
    MachineDestructionReceipt, Observation, Observations, PROTOCOL, PublicationCloneRequest,
    RestoreRequest, RetireRequest, StartRequest, Status, StatusExt as _, StopReceipt, StopRequest,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

pub struct TestHarness {
    pub _tmp: TempDir,
    pub state_dir: PathBuf,
    pub socket_dir: PathBuf,
    pub socket: PathBuf,
    pub store: Arc<RegistryStore>,
    pub drivers: Arc<HostDrivers>,
    pub clock: Arc<dyn Clock>,
    pub server: Option<RuntimeServer>,
    pub image_sha: String,
    pub kernel_sha: String,
    pub vmm_sha: String,
}

impl TestHarness {
    pub fn start() -> Result<Self> {
        let tmp = tempfile::Builder::new()
            .prefix("sws-")
            .tempdir_in("/tmp")
            .or_else(|_| TempDir::new())
            .context("create temp dir")?;
        let state_dir = tmp.path().join("state");
        std::fs::create_dir(&state_dir)?;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;

        let socket_dir = tmp.path().join("run");
        std::fs::create_dir(&socket_dir)?;
        std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o750))?;
        let socket = socket_dir.join("api.sock");
        let gid = std::fs::metadata(&socket_dir)?.gid();

        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let store = Arc::new(RegistryStore::open(&state_dir, Arc::clone(&clock))?);
        let drivers = Arc::new(HostDrivers::fake());
        let server = RuntimeServer::start(
            Arc::clone(&store),
            Arc::clone(&drivers),
            socket.clone(),
            gid,
        )?;

        Ok(Self {
            _tmp: tmp,
            state_dir,
            socket_dir,
            socket,
            store,
            drivers,
            clock,
            server: Some(server),
            image_sha: sha256_hex(b"test-image"),
            kernel_sha: sha256_hex(b"test-kernel"),
            vmm_sha: sha256_hex(b"test-vmm"),
        })
    }

    pub async fn seed_artifacts(&self) -> Result<()> {
        for (kind, sha, user, krel, rver) in [
            ("image", &self.image_sha, Some("forge"), None, None),
            ("kernel", &self.kernel_sha, None, Some("6.12"), None),
            ("vmm", &self.vmm_sha, None, None, Some("1.9")),
        ] {
            let desc = ArtifactDescription {
                kind: kind.to_owned(),
                manifest_sha256: sha.clone(),
                architecture: std::env::consts::ARCH.to_owned(),
                guest_user: user.map(str::to_owned),
                kernel_release: krel.map(str::to_owned),
                runtime_version: rver.map(str::to_owned),
                files: Vec::new(),
            };
            let body = serde_json::to_vec(&desc)?;
            let resp = raw_http(
                &self.socket,
                "POST",
                &format!("/v1/artifacts/{kind}/{sha}"),
                &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
                Some(&body),
            )
            .await?;
            assert_eq!(
                resp.status,
                200,
                "seed {kind}: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }
        Ok(())
    }

    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(server) = self.server.take() {
            server.shutdown().await?;
        }
        drop(self.drivers);
        drop(self.store);
        Ok(())
    }

    pub fn runtime_client(&self) -> LocalRuntime {
        LocalRuntime {
            http: Arc::new(LocalUnixHttp),
            socket: self.socket.clone(),
        }
    }
}

/// Mirror of `sw_provider_firecracker::client::Runtime` (which is module-private)
/// exercising the exact public `sw_provider_firecracker::wire::*` types over `UnixHttp`.
#[derive(Clone)]
pub struct LocalRuntime {
    http: Arc<dyn UnixHttp>,
    socket: PathBuf,
}

impl LocalRuntime {
    async fn exchange<T: DeserializeOwned>(
        &self,
        what: &str,
        method: &str,
        path: String,
        body: Option<Vec<u8>>,
    ) -> Result<T> {
        let req = HttpRequest {
            socket: self.socket.clone(),
            method: method.to_owned(),
            path,
            headers: vec![(
                sw_provider_firecracker::wire::PROTOCOL_HEADER.to_owned(),
                PROTOCOL.to_string(),
            )],
            body,
            timeout: jiff::SignedDuration::from_secs(30),
            limit: 32 << 20,
            transfer: sw_compute::Transfer::InMemory,
        };
        let answer = self.http.request(req).await?;
        if answer.status != 200 {
            let refusal: ApiError = serde_json::from_slice(&answer.body)?;
            bail!(
                "{what}: refused with {} {}: {}",
                answer.status,
                refusal.code,
                refusal.message
            );
        }
        Ok(serde_json::from_slice(&answer.body)?)
    }

    fn body(value: &impl Serialize) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(value)?)
    }

    pub async fn known(&self) -> Result<Status> {
        let status: Status = self
            .exchange("status", "GET", "/v1/status".into(), None)
            .await?;
        let missing = status.missing();
        if status.protocol != PROTOCOL || !missing.is_empty() {
            bail!(
                "unknown runtime: protocol {} missing {missing:?}",
                status.protocol
            );
        }
        Ok(status)
    }

    pub async fn observations(&self) -> Result<Observations> {
        self.exchange("observations", "GET", "/v1/observations".into(), None)
            .await
    }

    pub async fn observation(&self, machine_id: &str) -> Result<Option<Observation>> {
        let obs: Observations = self
            .exchange(
                "observation",
                "GET",
                format!("/v1/observations?machine={machine_id}"),
                None,
            )
            .await?;
        Ok(obs.machines.into_iter().next())
    }

    pub async fn generation_clones(&self) -> Result<Vec<GenerationClone>> {
        self.exchange(
            "generation clones",
            "GET",
            "/v1/generation-clones".into(),
            None,
        )
        .await
    }

    pub async fn launch(&self, request_id: &str) -> Result<(Option<LaunchAttempt>, i64)> {
        let mut cursor = String::new();
        let mut through = None;
        loop {
            let page: LaunchPage = self
                .exchange(
                    "launch history",
                    "GET",
                    format!("/v1/launches/page?cursor={cursor}"),
                    None,
                )
                .await?;
            let first = *through.get_or_insert(page.through);
            if let Some(found) = page
                .attempts
                .into_iter()
                .find(|a| a.request_id == request_id)
            {
                return Ok((Some(found), first));
            }
            match page.next {
                Some(next) if !next.is_empty() && next != cursor => cursor = next,
                _ => return Ok((None, first)),
            }
        }
    }

    pub async fn start(&self, machine: &str, request_id: &str) -> Result<LaunchAttempt> {
        let body = Self::body(&StartRequest {
            request_id: request_id.to_owned(),
        })?;
        self.exchange(
            "start",
            "POST",
            format!("/v1/machines/{machine}/start"),
            Some(body),
        )
        .await
    }

    pub async fn stop(&self, machine: &str, force: bool) -> Result<StopReceipt> {
        let body = Self::body(&StopRequest { force })?;
        self.exchange(
            "stop",
            "POST",
            format!("/v1/machines/{machine}/stop"),
            Some(body),
        )
        .await
    }

    pub async fn captures(&self) -> Result<Vec<MachineCapture>> {
        self.exchange("captures", "GET", "/v1/captures".into(), None)
            .await
    }

    pub async fn capture_restores(&self) -> Result<Vec<CaptureRestore>> {
        self.exchange(
            "capture restores",
            "GET",
            "/v1/capture-restores".into(),
            None,
        )
        .await
    }

    pub async fn capture(&self, machine: &str, req: &CaptureRequest) -> Result<MachineCapture> {
        let body = Self::body(req)?;
        self.exchange(
            "capture",
            "POST",
            format!("/v1/machines/{machine}/captures"),
            Some(body),
        )
        .await
    }

    pub async fn restore(&self, capture: &str, req: &RestoreRequest) -> Result<CaptureRestore> {
        let body = Self::body(req)?;
        self.exchange(
            "restore",
            "POST",
            format!("/v1/captures/{capture}/restores"),
            Some(body),
        )
        .await
    }

    pub async fn retire(&self, capture: &str, req: &RetireRequest) -> Result<MachineCapture> {
        let body = Self::body(req)?;
        self.exchange(
            "retire",
            "POST",
            format!("/v1/captures/{capture}/retirement"),
            Some(body),
        )
        .await
    }

    pub async fn clone_generation(&self, req: &CloneRequest) -> Result<GenerationClone> {
        let body = Self::body(req)?;
        self.exchange("clone", "POST", "/v1/generation-clones".into(), Some(body))
            .await
    }

    pub async fn bind_channel(&self, machine: &str, directory: &str) -> Result<serde_json::Value> {
        let body = Self::body(&ChannelRequest {
            directory: directory.to_owned(),
        })?;
        self.exchange(
            "broker channel",
            "PUT",
            format!("/v1/machines/{machine}/broker-channel"),
            Some(body),
        )
        .await
    }

    pub async fn application_base(&self) -> Result<ApplicationBaseHead> {
        self.exchange(
            "application base",
            "GET",
            "/v1/application-base".into(),
            None,
        )
        .await
    }

    pub async fn clone_publication(
        &self,
        req: &PublicationCloneRequest,
    ) -> Result<GenerationClone> {
        let body = Self::body(req)?;
        self.exchange(
            "clone application base",
            "POST",
            format!("/v1/application-bases/{}/clones", req.publication_id),
            Some(body),
        )
        .await
    }

    pub async fn destroy(
        &self,
        machine: &str,
        req: &DestroyRequest,
    ) -> Result<MachineDestructionReceipt> {
        let body = Self::body(req)?;
        self.exchange(
            "destroy",
            "POST",
            format!("/v1/machines/{machine}/destroy"),
            Some(body),
        )
        .await
    }
}

/// Async HTTP/1.1 adapter over `tokio::net::UnixStream` implementing `sw_compute::UnixHttp`.
#[derive(Debug, Clone, Default)]
pub struct LocalUnixHttp;

impl UnixHttp for LocalUnixHttp {
    fn request(
        &self,
        req: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<HttpResponse, ProcessError>> + Send>> {
        Box::pin(async move {
            let mut all_hdrs: Vec<(&str, &str)> = req
                .headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let has_ct = all_hdrs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
            if req.body.is_some() && !has_ct {
                all_hdrs.push(("Content-Type", "application/json"));
            }
            raw_http(
                &req.socket,
                &req.method,
                &req.path,
                &all_hdrs,
                req.body.as_deref(),
            )
            .await
            .map_err(|err| ProcessError::Io {
                program: format!("unix-http {} {}", req.method, req.path),
                message: err.to_string(),
            })
        })
    }
}

pub async fn raw_http(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    let mut stream = UnixStream::connect(socket)
        .await
        .with_context(|| format!("connect {}", socket.display()))?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: sw-machined\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if let Some(b) = body {
        stream.write_all(b).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("missing HTTP header terminator")?;
    let head = std::str::from_utf8(&raw[..sep])?;
    let body_raw = &raw[sep + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines.next().context("missing status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .context("missing status code")?
        .parse()?;

    let mut headers = Vec::new();
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            headers.push((k.to_owned(), v.to_owned()));
        }
    }

    let body = if chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let pos = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .context("invalid chunk size line")?;
        let line = std::str::from_utf8(&data[..pos])?;
        let token = line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(token, 16)?;
        data = &data[pos + 2..];
        if len == 0 {
            break;
        }
        out.extend_from_slice(&data[..len]);
        data = &data[len + 2..];
    }
    Ok(out)
}

pub fn has_protocol_header(resp: &HttpResponse) -> bool {
    let expected = PROTOCOL_VERSION.to_string();
    resp.headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case(PROTOCOL_HEADER) && v == &expected)
}
