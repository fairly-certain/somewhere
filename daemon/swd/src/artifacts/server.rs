//! Read-only HTTP artifact cache server (`forged --serve-artifacts`):
//! `GET /sha256/<64-hex>` for clients on the configured IPv4 CIDR only.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::SwdError;

const MAX_CONCURRENT: usize = 32;

#[derive(Debug, Clone, Copy)]
struct Ipv4Cidr {
    network: u32,
    mask: u32,
}

impl Ipv4Cidr {
    fn parse(text: &str) -> Result<Self, SwdError> {
        let (ip_str, prefix_str) = text
            .split_once('/')
            .ok_or_else(|| SwdError::Failed(format!("invalid Forge network {text:?}")))?;
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| SwdError::Failed(format!("invalid Forge network {text:?}")))?;
        let prefix: u32 = prefix_str
            .parse()
            .map_err(|_| SwdError::Failed(format!("invalid Forge network {text:?}")))?;
        if prefix > 32 {
            return Err(SwdError::Failed(format!("invalid Forge network {text:?}")));
        }
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        Ok(Self {
            network: u32::from(ip) & mask,
            mask,
        })
    }

    fn contains(self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => (u32::from(v4) & self.mask) == self.network,
            IpAddr::V6(_) => false,
        }
    }
}

#[derive(Clone)]
struct ServerState {
    sha_dir: PathBuf,
    allowed: Ipv4Cidr,
    slots: Arc<Semaphore>,
}

async fn get_artifact(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(state): State<ServerState>,
    AxumPath(digest): AxumPath<String>,
) -> Response {
    if !state.allowed.contains(peer.ip()) {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    if !super::valid_digest(&digest) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(_permit) = state.slots.clone().try_acquire_owned() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "busy").into_response();
    };
    let path = state.sha_dir.join(&digest);
    let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !meta.file_type().is_file() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(bytes) = tokio::fs::read(&path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    response
}

/// Validates the artifact cache server's bind address, allowed IPv4 CIDR, and root path.
pub fn validate_config(
    address: &str,
    network: &str,
    root: &std::path::Path,
) -> Result<(), SwdError> {
    let _ = parse_config(address, network, root)?;
    Ok(())
}

fn parse_config(
    address: &str,
    network: &str,
    root: &std::path::Path,
) -> Result<(Ipv4Addr, Ipv4Cidr), SwdError> {
    let config_err = |message: String| SwdError::Config {
        reason: "SW_DAEMON_CONFIG",
        message,
    };
    if address.is_empty() {
        return Err(config_err("missing --address".into()));
    }
    if network.is_empty() {
        return Err(config_err("missing --network".into()));
    }
    if !root.is_absolute() {
        return Err(config_err(format!(
            "the artefact root {:?} must be absolute",
            root
        )));
    }
    let allowed = Ipv4Cidr::parse(network).map_err(|e| config_err(e.to_string()))?;
    let ip: Ipv4Addr = address
        .parse()
        .map_err(|e| config_err(format!("invalid listen address {address:?}: {e}")))?;
    Ok((ip, allowed))
}

/// Runs the blocking artifact cache HTTP server until SIGINT/SIGTERM.
pub fn run(address: &str, port: u16, network: &str, root: PathBuf) -> Result<(), SwdError> {
    let (ip, allowed) = parse_config(address, network, &root)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| SwdError::Failed(format!("runtime: {e}")))?;
    runtime.block_on(async move {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(ip), port))
            .await
            .map_err(|e| SwdError::Failed(format!("cannot listen on {ip}:{port}: {e}")))?;
        let state = ServerState {
            sha_dir: root.join("sha256"),
            allowed,
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT)),
        };
        let app = Router::new()
            .route("/sha256/{digest}", get(get_artifact))
            .with_state(state);
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| SwdError::Failed(format!("artifact server failed: {e}")))
    })
}
