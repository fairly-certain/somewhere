//! The contract routes served to enrolled client devices over a remote carrier.
//!
//! The local socket proves its caller with `UnixStream::peer_cred()`; a remote carrier (a
//! Tailscale TCP+TLS listener, or later an `iroh` `sw-client/1` stream) proves a device key
//! instead, and hands the routes a [`RemoteClientEvidence`] as a request extension. The
//! [`remote_client_guard`] looks that key up in the enrolled client devices on every request,
//! so a revocation refuses the very next one, and inserts a [`Caller`] scoped to the device's
//! Contexts. The Context layer then refuses any other Context with `403`.
//!
//! [`remote_client_app`] serves only the kernel's contract routes (Views, Intents,
//! Operations, events, output, schemas, placement plans and terminals). The daemon peer routes
//! (`/v1/peers/*`), the host's physical seats (`/v1/devices/*`), its Tailscale node
//! (`/v1/host/tailscale/*`) and the client device administration (`/v1/client-devices/*`)
//! are refused with `403`: a client device is never a daemon peer and never manages devices.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use sw_kernel::{Code, Refusal};
use tokio::net::TcpListener;

use crate::client_devices::{
    ClientDevices, SEAT_OWNER_GRANT_PREFIX, SW_CLIENT_DEVICE_CONTEXT_FORBIDDEN,
    SW_CLIENT_DEVICE_FORBIDDEN, SW_CLIENT_DEVICE_REVOKED, SW_CLIENT_DEVICE_UNKNOWN, forbidden,
};
use crate::errors::unknown_route;
use crate::guard::{API_HEADER, Caller, RemoteClient, reason};
use crate::routes;
use crate::server::Transport;

/// The local socket address the remote carrier accepted a connection on, when known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteLocalAddr(pub SocketAddr);

/// What a remote carrier proved about one connection: the device key it authenticated, the
/// carrier's name, the login its identity layer reports, and where the connection came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteClientEvidence {
    pub device_key: String,
    pub carrier: String,
    pub peer_login: Option<String>,
    pub remote_addr: Option<SocketAddr>,
}

/// The path prefixes a client device never reaches: daemon peers, the host's Tailscale node,
/// and client device administration. Host-local KVM routes under `/v1/devices/*` are also
/// refused, while scoped screen-viewer and roster routes (`seats`, `status`, `screen/start`,
/// `screen/stop`) pass to [`crate::devices::router`] where fail-closed custody checks apply.
const LOCAL_ONLY: &[&str] = &["/v1/peers", "/v1/host/tailscale", "/v1/client-devices"];

/// Whether `path` is one of the local-only route families, or the `client_devices` View, or a
/// host-local KVM mutation/admin route under `/v1/devices`.
fn local_only(path: &str) -> bool {
    if path == "/v1/views/client_devices" {
        return true;
    }
    if path
        .strip_prefix("/v1/devices")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    {
        return !crate::devices_auth::is_remote_allowed_device_path(path);
    }
    LOCAL_ONLY.iter().any(|prefix| {
        path.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Whether a seat-paired/seat-granted client device may invoke `method` + `path`:
/// only the scoped remote seat routes and read-only `GET /v1/views/machines`.
fn seat_only_allowed(method: &Method, path: &str) -> bool {
    crate::devices_auth::is_remote_allowed_device_path(path)
        || (*method == Method::GET && path == "/v1/views/machines")
}

async fn refuse_local_only(request: Request) -> Response {
    forbidden(
        SW_CLIENT_DEVICE_FORBIDDEN,
        format!(
            "{} is not served to client devices; daemon peers, seats and client device administration stay on the local socket",
            request.uri().path()
        ),
    )
}

/// The remote carrier's guard, as `axum` middleware over the enrolled client devices: it
/// refuses a request without `X-Sw-API: 1` or with an `Origin`, one without carrier evidence,
/// and one from a device that is unknown, revoked, bound to another login or enrolled for no
/// Context. Otherwise the request runs as the device's person, scoped to its Contexts.
pub async fn remote_client_guard(
    State(devices): State<Arc<dyn ClientDevices>>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let marked = headers
        .get(API_HEADER)
        .is_some_and(|v| v.as_bytes() == b"1");
    if !marked || headers.contains_key(axum::http::header::ORIGIN) {
        return forbidden(
            reason::SW_REQUEST_HEADER,
            "remote Somewhere API requests need the X-Sw-API header and no Origin",
        );
    }
    let Some(evidence) = request.extensions().get::<RemoteClientEvidence>().cloned() else {
        return forbidden(
            reason::SW_REQUEST_PRINCIPAL,
            "the carrier proved no client device for this connection",
        );
    };
    let record = match devices.lookup_by_key(&evidence.device_key).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            return forbidden(
                SW_CLIENT_DEVICE_UNKNOWN,
                format!(
                    "no client device is enrolled for {} over {}",
                    evidence.device_key, evidence.carrier
                ),
            );
        }
        Err(error) => {
            let refusal = Refusal::new(Code::AuthorityUnavailable, error.reason, error.message);
            return crate::errors::raw(StatusCode::SERVICE_UNAVAILABLE, &refusal);
        }
    };
    if let Some(at) = record.revoked_at {
        return forbidden(
            SW_CLIENT_DEVICE_REVOKED,
            format!("client device {} was revoked at {at}", record.device_id),
        );
    }
    if let Some(login) = &evidence.peer_login
        && !record.login_or_owner_grant.starts_with("owner_grant:")
        && record.login_or_owner_grant != *login
    {
        return forbidden(
            reason::SW_REQUEST_PRINCIPAL,
            format!(
                "client device {} is bound to another login than {login}",
                record.device_id
            ),
        );
    }
    if record.allowed_contexts.is_empty() {
        return forbidden(
            SW_CLIENT_DEVICE_CONTEXT_FORBIDDEN,
            format!(
                "client device {} is enrolled for no Context",
                record.device_id
            ),
        );
    }
    if local_only(request.uri().path()) {
        return refuse_local_only(request).await;
    }
    if record
        .login_or_owner_grant
        .starts_with(SEAT_OWNER_GRANT_PREFIX)
        && !seat_only_allowed(request.method(), request.uri().path())
    {
        return forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            "seat-paired devices may only access remote seat routes and machine listings",
        );
    }
    request.extensions_mut().insert(Caller::for_remote_client(
        record.principal,
        RemoteClient {
            device_id: record.device_id,
            device_key: record.device_key,
            allowed_contexts: record.allowed_contexts,
        },
    ));
    next.run(request).await.into_response()
}

/// The contract routes for enrolled client devices: no peer credentials and no
/// `ConnectInfo<Connection>`, only the carrier's [`RemoteClientEvidence`].
pub fn remote_client_app(transport: Transport, client_devices: Arc<dyn ClientDevices>) -> Router {
    let allowed = transport.allowed_contexts.clone();
    let devices = crate::devices::router(transport.daemon.clone(), transport.device_seats.clone());
    let mut app = routes::router(transport)
        .merge(devices)
        .route("/v1/devices", any(refuse_local_only))
        .route("/v1/views/client_devices", any(refuse_local_only));
    for prefix in LOCAL_ONLY {
        app = app
            .route(prefix, any(refuse_local_only))
            .route(&format!("{prefix}/{{*rest}}"), any(refuse_local_only));
    }
    crate::context::apply_layer(app.fallback(unknown_route), allowed)
        .layer(axum::extract::DefaultBodyLimit::max(
            crate::extract::MAX_REQUEST_BODY,
        ))
        .layer(axum::middleware::map_request(crate::context::last_event_id))
        .layer(axum::middleware::from_fn_with_state(
            client_devices,
            remote_client_guard,
        ))
}

/// `app` with each request given the evidence `resolve` proves for its connection's far
/// end, unless the carrier already attached some. A connection `resolve` proves nothing for
/// passes on without evidence, and the guard refuses it.
pub fn with_evidence<F, Fut>(app: Router, resolve: F) -> Router
where
    F: Fn(SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Option<RemoteClientEvidence>> + Send + 'static,
{
    app.layer(axum::middleware::from_fn(
        move |mut request: Request, next: Next| {
            let resolve = resolve.clone();
            async move {
                let remote = request
                    .extensions()
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|c| c.0);
                if request.extensions().get::<RemoteClientEvidence>().is_none()
                    && let Some(remote) = remote
                    && let Some(evidence) = resolve(remote).await
                {
                    request.extensions_mut().insert(evidence);
                }
                next.run(request).await
            }
        },
    ))
}

/// Serves `app` (a [`remote_client_app`]) on `listener` until `shutdown` resolves, with HTTP/1.1
/// keep-alive and event streams, each request carrying the evidence `resolve` proves for its
/// connection. A TLS carrier terminates TLS before the bytes reach `app`, or serves
/// [`with_evidence`] through its own listener.
pub async fn serve_remote_tcp<F, Fut>(
    listener: TcpListener,
    app: Router,
    resolve: F,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()>
where
    F: Fn(SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Option<RemoteClientEvidence>> + Send + 'static,
{
    axum::serve(
        listener,
        with_evidence(app, resolve).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

#[cfg(test)]
mod tests {
    use super::local_only;
    use axum::http::Method;

    #[test]
    fn local_only_names_whole_route_families() {
        for path in [
            "/v1/peers",
            "/v1/peers/hello",
            "/v1/peers/replicate",
            "/v1/devices",
            "/v1/devices/share",
            "/v1/devices/stop",
            "/v1/devices/focus",
            "/v1/devices/permission",
            "/v1/devices/presleep",
            "/v1/devices/seat/list",
            "/v1/devices/seat/grant",
            "/v1/devices/seat/pair",
            "/v1/devices/seat/access-request/dismiss",
            "/v1/host/tailscale/status",
            "/v1/client-devices",
            "/v1/client-devices/enroll",
            "/v1/views/client_devices",
        ] {
            assert!(local_only(path), "{path}");
        }
        for path in [
            "/v1/peersx",
            "/v1/views/machines",
            "/v1/intents",
            "/v1/events",
            "/v1/devices/seats",
            "/v1/devices/status",
            "/v1/devices/screen/start",
            "/v1/devices/screen/stop",
            "/v1/devices/seat/lockdown",
            "/v1/devices/seat/redeem",
            "/v1/devices/seat/access-request",
            "/v1/devicesx/share",
        ] {
            assert!(!local_only(path), "{path}");
        }
    }

    #[test]
    fn seat_only_allowed_restricts_seat_devices_to_seat_routes_and_machine_listings() {
        for (method, path) in [
            (Method::GET, "/v1/devices/seats"),
            (Method::GET, "/v1/devices/status"),
            (Method::POST, "/v1/devices/screen/start"),
            (Method::POST, "/v1/devices/screen/stop"),
            (Method::POST, "/v1/devices/seat/lockdown"),
            (Method::POST, "/v1/devices/seat/access-request"),
            (Method::GET, "/v1/views/machines"),
        ] {
            assert!(super::seat_only_allowed(&method, path), "{method} {path}");
        }
        for (method, path) in [
            (Method::POST, "/v1/intents"),
            (Method::GET, "/v1/views/operations"),
            (Method::POST, "/v1/views/machines"),
            (Method::GET, "/v1/views/machines/extra"),
            (Method::GET, "/v1/events"),
            (Method::POST, "/v1/devices/share"),
            (Method::POST, "/v1/devices/seat/grant"),
            (Method::POST, "/v1/devices/screen/replace"),
        ] {
            assert!(!super::seat_only_allowed(&method, path), "{method} {path}");
        }
    }
}
