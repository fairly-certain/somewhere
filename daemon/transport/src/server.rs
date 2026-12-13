//! The routes over core's entry points, and the server that runs them on the socket.

use std::future::Future;
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{Map, Value, json};
use sw_contract as wire;
use sw_core::{Answered, Daemon, OperationRead};
use sw_kernel::delegation::Acting;
use sw_kernel::{
    Budget, Code, OperationId, Principal, Refusal, Scope, Submitted, reason as kernel_reason,
};
use tokio::net::UnixListener;

use crate::errors::{
    self, parse_after, parse_hydrate_max_bytes, parse_operation, unknown_route, unmapped,
};
use crate::guard::{self, Caller, Connection, Owner};
use crate::output::{self, Slots};
use crate::routes::Api;
use crate::routes::{self, *};
use crate::stream::{self, Frames, StreamConfig, Subject};
use crate::stream_metrics::{ExchangeCounter, StreamRegistry, collect_load_metrics};
use crate::terminal::{self, TerminalHost};
use crate::{mapping, views};

/// The routes over one daemon's entry points.
#[derive(Debug, Clone)]
pub struct Transport {
    pub(crate) daemon: Daemon,
    pub(crate) streams: Arc<Streams>,
    /// The file this daemon logs to, which its daemon View names, so a client that cannot
    /// reach it reads where to look from the last answer rather than assuming a path.
    log: Option<std::path::PathBuf>,
    fleet: Option<Arc<dyn Fleet>>,
    forwards: Option<Arc<dyn ForwardBindings>>,
    readiness: Option<Arc<dyn Readiness>>,
    terminals: Option<Arc<dyn TerminalHost>>,
    pub(crate) fast: Option<Arc<dyn crate::fast::FastReads>>,
    pub(crate) preview_urls: Option<Arc<dyn crate::preview::PreviewUrls>>,
    pub(crate) device_seats: Option<Arc<dyn crate::devices::DeviceSeats>>,
    pub(crate) host_tailscale: Option<Arc<dyn crate::host_tailscale::HostTailscale>>,
    pub(crate) allowed_contexts: crate::context::AllowedContexts,
    pub(crate) client_devices: Option<Arc<dyn crate::client_devices::ClientDevices>>,
}

/// Live loopback bindings. The operation receipt is only written once the listener closes.
pub trait ForwardBindings: Send + Sync + std::fmt::Debug {
    /// Address and whether the upstream accepts raw TCP.
    fn binding(&self, id: OperationId) -> Option<(std::net::SocketAddr, bool)>;
}

/// The other daemons this daemon knows, as rows of its `daemon` View: the federation's
/// enrolled peers, each with whether it answered and how old its newest heartbeat is.
pub trait Fleet: Send + Sync + std::fmt::Debug {
    /// The peers' rows at `now`, as the contract's `CatalogueRow`.
    fn rows(&self, now: jiff::Timestamp) -> Vec<Value>;
    /// Active peer exchanges in flight.
    fn active_exchanges(&self) -> usize {
        0
    }
}

pub use crate::views::{Readiness, heartbeat_at};

/// What every stream of one transport shares: the encoded frames, the raw output slots and
/// the bounds.
#[derive(Debug)]
pub(crate) struct Streams {
    pub(crate) frames: Arc<Frames>,
    pub(crate) registry: Arc<StreamRegistry>,
    pub(crate) exchanges: Arc<ExchangeCounter>,
    outputs: Slots,
    pub(crate) config: StreamConfig,
}

impl Transport {
    pub fn new(daemon: Daemon) -> Self {
        Self::with_streams(daemon, StreamConfig::default())
    }

    /// The routes with the streams bounded by `config`.
    pub fn with_streams(daemon: Daemon, config: StreamConfig) -> Self {
        let config = StreamConfig {
            bucket: config.bucket.clamp(1, stream::RING),
            ..config
        };
        Self {
            daemon,
            streams: Arc::new(Streams {
                frames: Arc::new(Frames::new()),
                registry: Arc::new(StreamRegistry::default()),
                exchanges: Arc::new(ExchangeCounter::default()),
                outputs: Slots::new(config.output_streams),
                config,
            }),
            log: None,
            fleet: None,
            forwards: None,
            readiness: None,
            terminals: None,
            fast: None,
            preview_urls: None,
            device_seats: None,
            host_tailscale: None,
            allowed_contexts: crate::context::AllowedContexts::default(),
            client_devices: None,
        }
    }

    #[must_use]
    pub fn with_forwards(mut self, forwards: Arc<dyn ForwardBindings>) -> Self {
        self.forwards = Some(forwards);
        self
    }

    /// The routes naming `log` as the daemon's log in its daemon View.
    #[must_use]
    pub fn with_log(mut self, log: std::path::PathBuf) -> Self {
        self.log = Some(log);
        self
    }

    /// The routes with `fleet`'s rows in the `daemon` View beside this daemon's own.
    #[must_use]
    pub fn with_fleet(mut self, fleet: Arc<dyn Fleet>) -> Self {
        self.fleet = Some(fleet);
        self
    }

    /// The routes with the `readiness` View brought to the moment of each read by
    /// `readiness`.
    #[must_use]
    pub fn with_readiness(mut self, readiness: Arc<dyn Readiness>) -> Self {
        self.readiness = Some(readiness);
        self
    }

    /// The routes serving `/v1/terminal/{operation}` through `terminals`.
    #[must_use]
    pub fn with_terminals(mut self, terminals: Arc<dyn TerminalHost>) -> Self {
        self.terminals = Some(terminals);
        self
    }

    /// What brings the `readiness` View to the moment of a read, if anything does.
    pub(crate) fn readiness(&self) -> Option<&dyn Readiness> {
        self.readiness.as_deref()
    }
}

/// The Views [`app`] serves itself rather than the kernel: `GET /v1/views/daemon`,
/// `GET /v1/views/issues`, their MCP exports (`sw://views/daemon`, `sw://views/issues`), and
/// the local socket's `GET /v1/views/client_devices`. A composition that serves the kernel
/// through `app` names them in `KernelConfig::served_beside`, so a refusal lists them among
/// the Views.
pub const VIEWS: &[&str] = &["daemon", crate::issues::VIEW, crate::client_devices::VIEW];

/// The routes behind the guard, with every other path answered as unknown.
pub fn app(transport: Transport, owner: Owner) -> Router {
    let info = transport.daemon.info();
    let allowed = transport.allowed_contexts.clone();
    let mcp = crate::mcp::Mcp::new(transport.daemon.clone(), "swd", info.build.clone())
        .beside(transport.clone());
    let acp = crate::acp::Acp::new(transport.daemon.clone(), "swd", info.build.clone())
        .with_allowed_contexts(allowed.clone());
    let fast = crate::fast::router(transport.daemon.clone(), transport.fast.clone());
    let preview = crate::preview::router(transport.daemon.clone(), transport.preview_urls.clone());
    let devices = crate::devices::router(transport.daemon.clone(), transport.device_seats.clone());
    let host_tailscale =
        crate::host_tailscale::router(transport.daemon.clone(), transport.host_tailscale.clone());
    let ui = crate::ui::socket_router(transport.daemon.clone());
    let clients = crate::client_devices::router(
        transport.daemon.clone(),
        transport.client_devices(),
        transport.device_seats.clone(),
    );
    let app = routes::router(transport)
        .merge(crate::mcp::router(Arc::new(mcp)))
        .merge(fast)
        .merge(preview)
        .merge(devices)
        .merge(host_tailscale)
        .merge(clients)
        .merge(ui)
        .merge(crate::acp::router(Arc::new(acp)))
        .fallback(unknown_route);
    crate::context::apply_layer(app, allowed)
        .layer(axum::extract::DefaultBodyLimit::max(8 << 20))
        .layer(axum::middleware::map_request(crate::context::last_event_id))
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(owner),
            guard::guard,
        ))
}

/// Serves `app` on `listener` until `shutdown` resolves, reading each connection's peer
/// credentials.
pub async fn serve(
    listener: UnixListener,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(
        guard::BoundUnixListener(listener),
        app.into_make_service_with_connect_info::<Connection>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

/// A refusal as `(status, body)`, or the hand-written failure when even that cannot map.
fn refused(
    refusal: &Refusal,
    extra: Map<String, Value>,
) -> Result<(StatusCode, Box<wire::ErrorResponse>), Box<Response>> {
    errors::error_response(refusal, extra)
        .map(|body| (errors::status_of(refusal), Box::new(body)))
        .map_err(|e| Box::new(unmapped(e)))
}

macro_rules! refuse {
    ($response:ident, $refusal:expr) => {
        refuse!($response, $refusal, Map::new())
    };
    ($response:ident, $refusal:expr, $extra:expr) => {
        match refused(&$refusal, $extra) {
            Ok((status, body)) => $response::Error(status, body),
            Err(raw) => $response::Raw(raw),
        }
    };
}

impl Transport {
    /// The Operation as its wire type, read after an answer named it.
    async fn read(
        &self,
        id: OperationId,
        context: &sw_kernel::ContextId,
        hydrate_max_bytes: Option<usize>,
    ) -> Result<wire::Operation, Result<Refusal, Box<Response>>> {
        let mut read = match self.daemon.operation(id).await {
            Ok(Some(read))
                if matches!(read.record.principal, Principal::Daemon(_))
                    || &read.record.context == context =>
            {
                read
            }
            Ok(_) => {
                return Err(Ok(Refusal::new(
                    Code::Failed,
                    kernel_reason::SW_OPERATION_UNKNOWN,
                    format!("no Operation {id}"),
                )));
            }
            Err(error) => return Err(Ok(errors::refusal_of(&error))),
        };
        self.hydrate_if(&mut read, hydrate_max_bytes).await;
        self.wire(&read).map_err(|e| Err(Box::new(unmapped(e))))
    }

    /// An Operation another daemon owns that this daemon carried there, as its wire type
    /// with its owner as its authority, enforcing `context` isolation.
    async fn remote(
        &self,
        id: OperationId,
        context: &sw_kernel::ContextId,
    ) -> Option<Result<wire::Operation, serde_json::Error>> {
        crate::context::remote_wire(&self.daemon, id, context).await
    }

    /// An Operation as its wire type.
    pub(crate) fn wire(&self, read: &OperationRead) -> Result<wire::Operation, serde_json::Error> {
        let daemon = &self.daemon;
        mapping::operation(read, daemon.info(), &|name| {
            daemon.schema(name).map(|s| s.class)
        })
    }
}

impl Transport {
    /// This daemon's own row of the `daemon` View, as `GET /v1/daemon` answers it.
    async fn own_daemon_view(&self) -> GetDaemonResponse {
        let load = self.daemon.load();
        let fleet_exchanges = self.fleet.as_ref().map_or(0, |f| f.active_exchanges());
        let (cursor, metrics) = match collect_load_metrics(
            &self.daemon,
            &load,
            &self.streams.registry,
            &self.streams.exchanges,
            fleet_exchanges,
        )
        .await
        {
            Ok(res) => res,
            Err(error) => return refuse!(GetDaemonResponse, errors::refusal_of(&error)),
        };
        match mapping::daemon_view_with_metrics(
            self.daemon.info(),
            &load,
            &metrics,
            cursor,
            self.daemon.now(),
            self.log.as_deref(),
            heartbeat_at(&self.daemon).await,
        ) {
            Ok(view) => GetDaemonResponse::Status200(Box::new(view)),
            Err(error) => GetDaemonResponse::Raw(Box::new(unmapped(error))),
        }
    }

    /// The `daemon` View, as `GET /v1/views/daemon` and the MCP export's
    /// `sw://views/daemon` read it: this daemon's row with its labels and every daemon it
    /// knows.
    pub(crate) async fn daemon_view(&self) -> GetViewResponse {
        match self.own_daemon_view().await {
            // The View holds every daemon this one knows; `/v1/daemon` is its own row.
            GetDaemonResponse::Status200(mut view) => {
                let now = self.daemon.now();
                let labels = mapping::own_labels(
                    &self.daemon.info().id.to_string(),
                    heartbeat_at(&self.daemon).await,
                    now,
                );
                for row in &mut view.rows {
                    row.extend(labels.clone());
                }
                if let Some(fleet) = &self.fleet {
                    view.rows.extend(
                        fleet
                            .rows(now)
                            .into_iter()
                            .filter_map(|row| serde_json::from_value(row).ok()),
                    );
                }
                GetViewResponse::Status200(view)
            }
            GetDaemonResponse::Error(status, body) => GetViewResponse::Error(status, body),
            GetDaemonResponse::Raw(raw) => GetViewResponse::Raw(raw),
        }
    }
}

impl Api for Transport {
    async fn get_daemon(&self, _caller: Caller) -> GetDaemonResponse {
        self.own_daemon_view().await
    }

    async fn submit_intent(
        &self,
        caller: Caller,
        query: SubmitIntentQuery,
        body: wire::Intent,
    ) -> SubmitIntentResponse {
        let hydrate_max_bytes = match parse_hydrate_max_bytes(query.hydrate_max_bytes) {
            Ok(limit) => limit,
            Err(refusal) => return refuse!(SubmitIntentResponse, refusal),
        };
        let capability = serde_json::to_value(&body.capability).ok().and_then(|v| {
            v.as_str()
                .and_then(|c| sw_kernel::CapabilityName::new(c).ok())
        });
        let mut schema_in = capability
            .as_ref()
            .and_then(|c| self.daemon.schema(c))
            .and_then(|s| self.daemon.schema_digest(&s.capability));
        // A loaded bundle's capability is not in the composition's registry: the input schema
        // a new Intent is checked against is the one its registry row names now.
        if schema_in.is_none()
            && let Some(capability) = &capability
        {
            schema_in = self.loaded_schema(capability).await;
        }
        let intent = match mapping::intent(&body, &caller, self.daemon.info(), schema_in) {
            Ok(intent) => intent,
            Err(refusal) => return refuse!(SubmitIntentResponse, refusal),
        };
        // An Intent whose machine another daemon owns is carried there under a proxy, and
        // the client is answered with the Operation the owner admitted.
        if let Some(owner) = self.daemon.owner_of(&intent).await {
            let _exchange = self.streams.exchanges.track();
            return match self.daemon.carry(&owner, intent).await {
                Ok(carried) => match serde_json::from_value::<wire::Operation>(carried.operation) {
                    Ok(op) if carried.existing => SubmitIntentResponse::Status200(Box::new(op)),
                    Ok(op) => SubmitIntentResponse::Status202(Box::new(op)),
                    Err(error) => SubmitIntentResponse::Raw(Box::new(unmapped(error))),
                },
                Err(error) => refuse!(SubmitIntentResponse, errors::refusal_of(&error)),
            };
        }
        let answer = self.daemon.submit_read(intent.clone()).await;
        let (mut read, existing) = match answer {
            Ok(Answered {
                submitted,
                read: Some(read),
            }) => {
                let existing = matches!(
                    submitted,
                    Submitted::Existing { .. } | Submitted::Delivered { .. }
                );
                // A key accepted at an earlier epoch cannot be settled by key alone: the
                // earlier attempt may have happened, so the client reconciles.
                let epoch = read.record.pinned.daemon_epoch;
                if existing && epoch.is_some_and(|e| e != self.daemon.info().epoch) {
                    return self.reconcile(*read, hydrate_max_bytes).await;
                }
                (*read, existing)
            }
            Ok(Answered {
                submitted,
                read: None,
            }) => {
                return refuse!(
                    SubmitIntentResponse,
                    Refusal::new(
                        Code::Failed,
                        kernel_reason::SW_OPERATION_UNKNOWN,
                        format!("the kernel answered {submitted:?} and holds no record of it")
                    )
                );
            }
            Err(error) => {
                let refusal = errors::refusal_of(&error);
                if refusal.reason == kernel_reason::SW_INTENT_EXPIRED
                    && let Ok(Some(existing)) = self
                        .daemon
                        .by_key(Scope::of(&intent), intent.key.clone())
                        .await
                    && let Ok(Some(read)) = self.daemon.operation(existing).await
                {
                    return self.reconcile(read, hydrate_max_bytes).await;
                }
                let extra = if refusal.code == Code::IntentConflict {
                    crate::server_ops::intent_conflict(&self.daemon, &intent).await
                } else {
                    Map::new()
                };
                return refuse!(SubmitIntentResponse, refusal, extra);
            }
        };
        self.hydrate_if(&mut read, hydrate_max_bytes).await;
        match self.wire(&read) {
            Ok(wire) if existing => SubmitIntentResponse::Status200(Box::new(wire)),
            Ok(wire) => SubmitIntentResponse::Status202(Box::new(wire)),
            Err(error) => SubmitIntentResponse::Raw(Box::new(unmapped(error))),
        }
    }

    async fn get_intent(
        &self,
        caller: Caller,
        key: String,
        query: GetIntentQuery,
    ) -> GetIntentResponse {
        let hydrate_max_bytes = match parse_hydrate_max_bytes(query.hydrate_max_bytes) {
            Ok(limit) => limit,
            Err(refusal) => return refuse!(GetIntentResponse, refusal),
        };
        let key = match sw_kernel::IntentKey::new(key) {
            Ok(key) => key,
            Err(e) => {
                return refuse!(
                    GetIntentResponse,
                    Refusal::new(Code::Failed, kernel_reason::SW_INTENT_KEY, e.to_string())
                );
            }
        };
        let found = match self
            .daemon
            .by_key(
                Scope::root_in(caller.context.clone(), caller.principal),
                key,
            )
            .await
        {
            Ok(found) => found,
            Err(error) => return refuse!(GetIntentResponse, errors::refusal_of(&error)),
        };
        let Some(operation) = found else {
            // A 404 with the refusal's body, which the CLI reads as "not found" and a
            // retry of an explicit key relies on.
            return refuse!(
                GetIntentResponse,
                Refusal::new(
                    Code::Failed,
                    kernel_reason::SW_INTENT_UNKNOWN,
                    "no Operation is known under this key at this authority"
                )
                .with_hint("Not proof that nothing ran when the Intent's receipt expired: read the target's View, such as the machines View, before you send the call again.")
            );
        };
        match self
            .read(operation, &caller.context, hydrate_max_bytes)
            .await
        {
            Ok(wire) => GetIntentResponse::Status200(Box::new(wire)),
            Err(Ok(refusal)) => refuse!(GetIntentResponse, refusal),
            Err(Err(raw)) => GetIntentResponse::Raw(raw),
        }
    }

    async fn get_operation(
        &self,
        caller: Caller,
        id: String,
        query: GetOperationQuery,
    ) -> GetOperationResponse {
        let hydrate_max_bytes = match parse_hydrate_max_bytes(query.hydrate_max_bytes) {
            Ok(limit) => limit,
            Err(refusal) => return refuse!(GetOperationResponse, refusal),
        };
        let id = match parse_operation(&id) {
            Ok(id) => id,
            Err(refusal) => return refuse!(GetOperationResponse, refusal),
        };
        match self.read(id, &caller.context, hydrate_max_bytes).await {
            Ok(mut wire) => {
                // A loopback address belongs to this host only. Never advertise it through a peer.
                if caller.remote_client.is_none()
                    && !wire.cancel_requested
                    && let Some((addr, tcp)) = self.forwards.as_ref().and_then(|f| f.binding(id))
                {
                    wire.result.insert("listen_host".into(), json!(addr.ip()));
                    wire.result.insert("listen_port".into(), json!(addr.port()));
                    wire.result.insert("raw_tcp".into(), json!(tcp));
                }
                GetOperationResponse::Status200(Box::new(wire))
            }
            Err(Ok(refusal)) if refusal.reason == kernel_reason::SW_OPERATION_UNKNOWN => {
                match self.remote(id, &caller.context).await {
                    Some(Ok(wire)) => GetOperationResponse::Status200(Box::new(wire)),
                    Some(Err(error)) => GetOperationResponse::Raw(Box::new(unmapped(error))),
                    None => refuse!(GetOperationResponse, refusal),
                }
            }
            Err(Ok(refusal)) => refuse!(GetOperationResponse, refusal),
            Err(Err(raw)) => GetOperationResponse::Raw(raw),
        }
    }

    async fn submit_operation_intent(
        &self,
        caller: Caller,
        id: String,
        body: wire::Intent,
    ) -> SubmitOperationIntentResponse {
        // The daemon's own ID names its current lifetime, as the installer's give-way sends it.
        let id = if id == self.daemon.info().id.to_string() {
            self.daemon.info().lifetime
        } else {
            match parse_operation(&id) {
                Ok(id) => id,
                Err(refusal) => return refuse!(SubmitOperationIntentResponse, refusal),
            }
        };
        let (intent, by, delegation) =
            match mapping::operation_intent(&body, &caller, self.daemon.info()) {
                Ok(delivered) => delivered,
                Err(refusal) => return refuse!(SubmitOperationIntentResponse, refusal),
            };
        // An Operation another daemon owns that this one carried there: the Operation Intent
        // is carried to it the same way, with the Operation as its parent.
        if let Ok(Some(existing)) = self.daemon.operation(id).await {
            if !matches!(existing.record.principal, Principal::Daemon(_))
                && existing.record.context != caller.context
            {
                return refuse!(
                    SubmitOperationIntentResponse,
                    Refusal::new(
                        Code::Failed,
                        kernel_reason::SW_OPERATION_UNKNOWN,
                        format!("no Operation {id}")
                    )
                );
            }
        } else if let Some(remote) = self.daemon.remote(id).await {
            if !crate::context::remote_visible(&remote, &caller.context) {
                return refuse!(
                    SubmitOperationIntentResponse,
                    Refusal::new(
                        Code::Failed,
                        kernel_reason::SW_OPERATION_UNKNOWN,
                        format!("no Operation {id}")
                    )
                );
            }
            let mut carried = match mapping::carried_operation_intent(&body, id, by, delegation) {
                Ok(carried) => carried,
                Err(refusal) => return refuse!(SubmitOperationIntentResponse, refusal),
            };
            carried.context = caller.context.clone();
            let owner = remote.authority().to_string();
            let _exchange = self.streams.exchanges.track();
            return match self.daemon.carry(&owner, carried).await {
                Ok(c) => match serde_json::from_value::<wire::Operation>(c.operation) {
                    Ok(op) => SubmitOperationIntentResponse::Status202(Box::new(op)),
                    Err(error) => SubmitOperationIntentResponse::Raw(Box::new(unmapped(error))),
                },
                Err(error) => refuse!(SubmitOperationIntentResponse, errors::refusal_of(&error)),
            };
        }
        if let Some(delegation) = delegation
            && let Err(error) = self
                .daemon
                .check_delegation(by.clone(), delegation, Acting::Sending)
                .await
        {
            // A run delivers only under a grant in force.
            return refuse!(SubmitOperationIntentResponse, errors::refusal_of(&error));
        }
        let read = match self.daemon.deliver_read(id, intent, by).await {
            Ok(Answered {
                read: Some(read), ..
            }) => read,
            Ok(Answered { read: None, .. }) => {
                return refuse!(
                    SubmitOperationIntentResponse,
                    Refusal::new(
                        Code::Failed,
                        kernel_reason::SW_OPERATION_UNKNOWN,
                        format!("no Operation {id}")
                    )
                );
            }
            Err(error) => {
                return refuse!(SubmitOperationIntentResponse, errors::refusal_of(&error));
            }
        };
        match self.wire(&read) {
            Ok(wire) => SubmitOperationIntentResponse::Status202(Box::new(wire)),
            Err(error) => SubmitOperationIntentResponse::Raw(Box::new(unmapped(error))),
        }
    }

    async fn get_view(
        &self,
        caller: Caller,
        name: String,
        query: GetViewQuery,
        sw_delegation: Option<wire::DecisionId>,
    ) -> GetViewResponse {
        let offset = match crate::views_args::parse_cursor_offset(query.cursor.as_ref()) {
            Ok(offset) => offset,
            Err(refusal) => return refuse!(GetViewResponse, refusal),
        };
        let operation = match &query.operation {
            None => None,
            Some(id) => match parse_operation(&id.to_string()) {
                Ok(id) => Some(id),
                Err(refusal) => return refuse!(GetViewResponse, refusal),
            },
        };
        let mut arguments = views::query_arguments(&query);
        if caller.all_contexts {
            arguments.insert("all_contexts".into(), "true".into());
        }
        if name == "daemon" {
            if let Err(refusal) =
                views::validate_query_arguments(&self.daemon, "daemon", &arguments).await
            {
                return refuse!(GetViewResponse, refusal);
            }
            return self.daemon_view().await;
        }
        let delegation = sw_delegation
            .as_ref()
            .and_then(|d| serde_json::to_value(d).ok())
            .and_then(|v| v.as_str().map(str::to_owned));
        let reader = match views::reader(&self.daemon, &caller, delegation.as_deref()).await {
            Ok(reader) => reader,
            Err(refusal) => return refuse!(GetViewResponse, refusal),
        };
        // An agent's reads take the agent budget unless they name one.
        let fallback = if reader.delegation.is_some() {
            8192
        } else {
            16384
        };
        let budget = Budget {
            rows: query.rows.and_then(|r| usize::try_from(r).ok()),
            bytes: Some(
                query
                    .bytes
                    .and_then(|b| usize::try_from(b).ok())
                    .unwrap_or(fallback),
            ),
        };
        let read = views::Query {
            name,
            operation,
            arguments,
            budget,
            offset,
            context: caller.context.clone(),
        };
        match views::read_wire(&self.daemon, &reader, read, self.readiness()).await {
            Ok(view) => GetViewResponse::Status200(Box::new(view)),
            Err(refusal) => refuse!(GetViewResponse, refusal),
        }
    }

    async fn get_schema(&self, _caller: Caller, digest: String) -> GetSchemaResponse {
        let found = self.daemon.schema_by_digest(&digest);
        let Some(schema) = found else {
            return refuse!(
                GetSchemaResponse,
                Refusal::new(
                    Code::Failed,
                    sw_kernel::Reason::new("SW_SCHEMA_UNKNOWN"),
                    format!("no registered capability has the schema {digest}")
                )
            );
        };
        let document = json!({
            "contract_version": wire::CONTRACT_VERSION,
            "digest": digest,
            "dialect": "https://json-schema.org/draft/2020-12/schema",
            "limits": {"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 50, "remote_refs": false},
            "schema": schema,
        });
        match serde_json::from_value(document) {
            Ok(document) => GetSchemaResponse::Status200(Box::new(document)),
            Err(error) => GetSchemaResponse::Raw(Box::new(unmapped(error))),
        }
    }

    async fn plan_placement(
        &self,
        _caller: Caller,
        body: wire::PlacementRequirements,
    ) -> PlanPlacementResponse {
        let requirements = match serde_json::to_value(&body) {
            Ok(requirements) => requirements,
            Err(error) => return PlanPlacementResponse::Raw(Box::new(unmapped(error))),
        };
        // The planner computes the plan now from this daemon's Views; nothing is recorded.
        let plan = match self.daemon.plan_placement(requirements).await {
            Ok(plan) => plan,
            Err(error) => return refuse!(PlanPlacementResponse, errors::refusal_of(&error)),
        };
        match serde_json::from_value(plan) {
            Ok(plan) => PlanPlacementResponse::Status200(Box::new(plan)),
            Err(error) => PlanPlacementResponse::Raw(Box::new(unmapped(error))),
        }
    }

    async fn stream_events(
        &self,
        caller: Caller,
        query: StreamEventsQuery,
    ) -> StreamEventsResponse {
        let after = match parse_after(query.after.as_ref()) {
            Ok(after) => after,
            Err(refusal) => return refuse!(StreamEventsResponse, refusal),
        };
        let view = query.view.unwrap_or_else(|| "machines".into());
        let start = stream::start(&self.daemon, after, &view).await;
        let s = &self.streams;
        caller.bound_stream_buffer(s.config.max_lag_bytes);
        StreamEventsResponse::Status200(stream::body(
            self.daemon.clone(),
            s.frames.clone(),
            s.registry.clone(),
            s.config,
            Subject::All,
            (!caller.all_contexts).then_some(caller.context),
            view,
            start,
        ))
    }

    async fn stream_operation_journal(
        &self,
        caller: Caller,
        id: String,
        query: StreamOperationJournalQuery,
    ) -> StreamOperationJournalResponse {
        let id = match parse_operation(&id) {
            Ok(id) => id,
            Err(refusal) => return refuse!(StreamOperationJournalResponse, refusal),
        };
        let after = match parse_after(query.after.as_ref()) {
            Ok(after) => after,
            Err(refusal) => return refuse!(StreamOperationJournalResponse, refusal),
        };
        let s = &self.streams;
        caller.bound_stream_buffer(s.config.max_lag_bytes);
        if matches!(self.daemon.operation(id).await, Ok(None))
            && let Some(remote) = self.daemon.remote(id).await
        {
            if !crate::context::remote_visible(&remote, &caller.context) {
                return refuse!(
                    StreamOperationJournalResponse,
                    Refusal::new(
                        Code::Failed,
                        kernel_reason::SW_OPERATION_UNKNOWN,
                        format!("no Operation {id}")
                    )
                );
            }
            return StreamOperationJournalResponse::Status200(stream::remote_body(
                self.daemon.clone(),
                s.frames.clone(),
                s.registry.clone(),
                s.config,
                id,
                remote.authority(),
                caller.context,
                after,
            ));
        }
        match stream::start_operation(&self.daemon, &s.frames, id, &caller.context, after).await {
            Ok(start) => StreamOperationJournalResponse::Status200(stream::body(
                self.daemon.clone(),
                s.frames.clone(),
                s.registry.clone(),
                s.config,
                Subject::Operation(id),
                Some(caller.context),
                "operation".into(),
                start,
            )),
            Err(refusal) => refuse!(StreamOperationJournalResponse, refusal),
        }
    }

    async fn stream_output(
        &self,
        caller: Caller,
        machine: String,
        query: StreamOutputQuery,
        _sw_delegation: Option<wire::DecisionId>,
    ) -> StreamOutputResponse {
        let s = &self.streams;
        match output::body(
            &self.daemon,
            &s.outputs,
            s.config,
            &caller,
            &machine,
            &query,
        )
        .await
        {
            Ok(body) => StreamOutputResponse::Status200(body),
            Err(refusal) => refuse!(StreamOutputResponse, refusal),
        }
    }

    async fn stream_terminal(
        &self,
        caller: Caller,
        operation: String,
        _: Option<wire::DecisionId>,
    ) -> StreamTerminalResponse {
        match terminal::stream_body(
            &self.daemon,
            self.terminals.as_ref(),
            &operation,
            &caller.principal,
            &caller.context,
        )
        .await
        {
            Ok(body) => StreamTerminalResponse::Status200(body),
            Err(refusal) => refuse!(StreamTerminalResponse, refusal),
        }
    }

    async fn write_terminal(
        &self,
        caller: Caller,
        operation: String,
        _: Option<wire::DecisionId>,
        body: wire::TerminalInput,
    ) -> WriteTerminalResponse {
        match terminal::write_input(
            &self.daemon,
            self.terminals.as_ref(),
            &operation,
            &caller.principal,
            &caller.context,
            body,
        )
        .await
        {
            Ok(()) => WriteTerminalResponse::Status204,
            Err(refusal) => refuse!(WriteTerminalResponse, refusal),
        }
    }
}
