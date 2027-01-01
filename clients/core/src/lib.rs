//! The Forge client core: one implementation of the client-runtime contract
//! (core-and-federation.md, "Clients") for the Mac, iOS and Android apps, exposed through
//! UniFFI. It talks to `forged` over its Unix socket and keeps its own SQLite file.
//!
//! The public API is blocking: every call runs on the caller's thread, and a subscription
//! runs on a thread of its own and calls the host's listener. The host wraps the calls in
//! its own concurrency (a Swift `Task`, a Kotlin coroutine). No async runtime is linked.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

uniffi::setup_scaffolding!();

pub mod compat;
pub mod context;
pub mod core;
mod devices;
mod devices_replace;
mod devices_screen_start;
pub mod error;
pub mod exec_output;
pub mod fleet_convergence;
mod fleet_convergence_types;
mod host_tailscale;
pub mod http;
mod intent_support;
pub mod intents;
mod operation_hydrate;
pub mod operations;
pub mod output;
mod pool;
pub mod preview;
pub mod runtime;
pub mod seat_auth;
pub mod session;
pub mod sse;
pub mod store;
pub mod transport;
pub mod typed_intents;
pub mod update_requests;
pub mod updates;
pub mod views;

#[cfg(feature = "fake-daemon")]
pub mod fake;
#[cfg(feature = "fake-daemon")]
pub mod fixture;

use std::collections::HashMap;
use std::sync::Arc;

pub use crate::compat::{SkewDirection, VersionSkew, assess_version_skew, assess_version_skew_for};
pub use crate::core::{
    CancelStatus, CoreConfig, OperationRecord, Outcome, ReconcileReason, ReconcileResult, Refusal,
    StreamListener, StreamState, Submission, Subscription, ViewPage, default_config,
};
pub use crate::devices::SeatScreenStart;
pub use crate::devices_replace::ScreenReplace;
pub use crate::error::CoreError;
pub use crate::fleet_convergence::{
    DECISIONS_VIEW, FleetConvergenceTree, MACHINES_VIEW, PEERS_VIEW, PeerBundle, PeerClaimV2,
    PeerConvergenceNode, PeerNodeRole, PeerProtocols, PeerRelease, PeerRow, PeerUpdateStatus,
    PendingDecision, QuarantineRow, RiskTierAutonomy, RiskTierAutonomyConfig,
    SandboxConvergenceNode, SnoozeRow, UpdatesConvergenceSnapshot, approve_intent_body,
    deny_intent_body, snooze_intent_body,
};
pub use crate::http::RequestSigner;
pub use crate::intents::is_valid_intent_key;
pub use crate::operations::{InteractionPrompt, extract_interaction_prompt};
pub use crate::output::{OutputEnd, OutputListener, OutputQuery, RawOutput};
pub use crate::preview::PreviewUrl;
pub use crate::runtime::{HostClock, SystemClock};
pub use crate::seat_auth::{
    ControllerKey, ExternalP256Signer, IrohMediaEndpoints, P256Signer, RelayDescriptor,
    SeatAuthError, SeatCapabilities, SeatLockdownRequest, SeatPairRedeemRequest, SeatPairUri,
    SeatSessionParams, SeatSessionRequest, SoftwareP256Identity, TailnetBindHeaders,
};
pub use crate::session::RetryPolicy;
pub use crate::sse::Frame;
pub use crate::store::{
    DaemonInfo, IntentRecord, IntentState, OversizeArguments, PersistedArguments,
};
pub use crate::transport::{
    ClientStream, ForeignConnector, ForeignStream, ForeignStreamConnector, Interrupter,
    StreamConnector, StreamError, UnixStreamConnector,
};
pub use crate::typed_intents::CapabilityName;
pub use crate::update_requests::{
    FleetConvergeRequest, HostUpgradeRequest, ReleaseQuarantineRequest, SnoozeDecisionRequest,
};
pub use crate::updates::{
    ClientDownload, ClientPresence, ClientPresenceInput, ClientReloadSignal, HostUpdateStatus,
    UpdateChannel, UpdateClientCatalogEntry, UpdateClientTarget, UpdateState, UpdateStatusError,
    UpdatesSnapshot, parse_reload_signal, rollout_bucket,
};
pub use crate::views::{ViewDocument, ViewRows, read_all_pages};

use crate::core::Inner;
use crate::error::Result;
use crate::views::Target;

/// One client's runtime over one daemon socket and one store file.
#[derive(Debug, uniffi::Object)]
pub struct Core {
    inner: Arc<Inner>,
}

#[uniffi::export]
impl Core {
    /// Opens the store and prepares the session. Nothing is sent until the first call.
    #[uniffi::constructor]
    pub fn new(config: CoreConfig) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            inner: Inner::open_system(config)?,
        }))
    }

    /// As `new`, on the host's clock: a fixture replay advances it by hand.
    #[uniffi::constructor]
    pub fn with_clock(config: CoreConfig, clock: Arc<dyn HostClock>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            inner: Inner::open(config, clock)?,
        }))
    }

    /// As `new`, dialing the daemon through the host's connector (a Named Pipe, a TLS
    /// session, a tunnel) instead of the Unix socket `config.socket_path` names; the path
    /// still keys the store's daemon record.
    #[uniffi::constructor]
    pub fn with_connector(
        config: CoreConfig,
        connector: Arc<dyn ForeignStreamConnector>,
    ) -> Result<Arc<Self>> {
        Self::with_transport(config, None, Arc::new(ForeignConnector(connector)))
    }

    /// As `with_connector`, on the host's clock.
    #[uniffi::constructor]
    pub fn with_clock_and_connector(
        config: CoreConfig,
        clock: Arc<dyn HostClock>,
        connector: Arc<dyn ForeignStreamConnector>,
    ) -> Result<Arc<Self>> {
        Self::with_transport(config, Some(clock), Arc::new(ForeignConnector(connector)))
    }

    /// The daemon last negotiated on this socket, from this session or the store.
    pub fn daemon(&self) -> Result<Option<DaemonInfo>> {
        if let Some(d) = self.inner.session.current() {
            return Ok(Some(d));
        }
        self.inner.store().daemon(&self.inner.cfg.socket_path)
    }

    /// Re-reads the daemon View: on foreground or a network change. Streams reconnect only
    /// when this fails.
    pub fn probe(&self) -> Result<DaemonInfo> {
        match self.inner.session.negotiate(self.inner.now()) {
            Ok(d) => {
                self.inner.remember_daemon(&d);
                self.inner.answered();
                Ok(d)
            }
            Err(e) => {
                if matches!(e, CoreError::Unreachable { .. }) {
                    self.inner.retry.failed();
                    self.inner.interrupt_streams();
                }
                Err(e)
            }
        }
    }

    /// Waits until the daemon on the socket answers with a build other than `previous`, as
    /// after a give-way or an install, and returns it; None when `deadline_ms` passes first.
    /// Each attempt is a probe, and the wait between attempts is the retry owner's jittered
    /// backoff, so the host keeps no sleep of its own. The previous build still answering is
    /// a failed attempt, as an unreachable socket is; any other error ends the wait.
    pub fn wait_for_daemon(
        &self,
        previous: Option<String>,
        deadline_ms: u64,
    ) -> Result<Option<DaemonInfo>> {
        let until = self.inner.now().saturating_add(deadline_ms as i64);
        loop {
            let delay = match self.inner.session.negotiate(self.inner.now()) {
                Ok(d) if d.build != previous => {
                    self.inner.remember_daemon(&d);
                    self.inner.answered();
                    return Ok(Some(d));
                }
                Ok(_) => self.inner.retry.failed(),
                Err(CoreError::Unreachable { .. }) => {
                    self.inner.interrupt_streams();
                    self.inner.retry.failed()
                }
                Err(e) => return Err(e),
            };
            let left = until.saturating_sub(self.inner.now());
            if left <= 0 {
                return Ok(None);
            }
            self.inner
                .retry
                .wait(delay.min(std::time::Duration::from_millis(left as u64)));
        }
    }

    /// One View page within a row and byte budget; `cursor` is a continuation for the next.
    pub fn view(
        &self,
        name: String,
        cursor: Option<String>,
        rows: Option<u32>,
        bytes: Option<u32>,
    ) -> Result<ViewPage> {
        self.inner.view(&name, cursor.as_deref(), rows, bytes)
    }

    /// One page of a View that takes a subject, such as `readiness` for `vpn`.
    pub fn view_of(
        &self,
        name: String,
        subject: String,
        cursor: Option<String>,
        rows: Option<u32>,
        bytes: Option<u32>,
    ) -> Result<ViewPage> {
        self.inner
            .view_of(&name, Some(&subject), cursor.as_deref(), rows, bytes)
    }

    /// One page of a View that takes arguments beyond a subject, such as `qa-plan` with its
    /// `namespace`, `apps` and `branch`, each sent as a query argument in name order.
    pub fn view_with(
        &self,
        name: String,
        arguments: HashMap<String, String>,
        cursor: Option<String>,
        rows: Option<u32>,
        bytes: Option<u32>,
    ) -> Result<ViewPage> {
        let mut arguments: Vec<(String, String)> = arguments.into_iter().collect();
        arguments.sort();
        self.inner
            .view_with(&name, &arguments, cursor.as_deref(), rows, bytes)
    }

    /// Follows a View: its page first unless resuming from `from_cursor`, then its events.
    pub fn subscribe(
        &self,
        view: String,
        from_cursor: Option<String>,
        listener: Arc<dyn StreamListener>,
    ) -> Arc<Subscription> {
        views::spawn(
            self.inner.clone(),
            Target::View(view),
            from_cursor,
            listener,
        )
    }

    /// Sets the active Context sent as `X-Sw-Context` on subsequent requests.
    /// Passing `None`, `""`, or `"default"` selects the default Context.
    pub fn set_context(&self, context: Option<String>) -> Result<()> {
        self.inner.set_context(context.as_deref())
    }

    /// Returns the currently configured non-default Context, if any.
    pub fn context(&self) -> Option<String> {
        self.inner.active_context()
    }

    /// Enables or disables cross-context overview reads (`X-Sw-All-Contexts: 1`) on supported
    /// Views (`machines`, `machine-summary`, `endpoints`, `issues`) and their event streams.
    pub fn set_all_contexts(&self, enabled: bool) {
        self.inner.set_all_contexts(enabled);
    }

    /// Whether cross-context overview reads are enabled.
    pub fn all_contexts(&self) -> bool {
        self.inner.all_contexts()
    }

    /// Submits a root Intent. A key the store holds is a retry of that Intent.
    pub fn submit(
        &self,
        capability: String,
        arguments: String,
        key: Option<String>,
    ) -> Result<Submission> {
        self.inner.submit(&capability, &arguments, key)
    }

    /// Submits a root Intent in an explicit Context (falling back to the core's active Context
    /// when `context` is `None` or blank; `"default"` explicitly targets the default Context).
    pub fn submit_in_context(
        &self,
        capability: String,
        arguments: String,
        key: Option<String>,
        context: Option<String>,
    ) -> Result<Submission> {
        self.inner
            .submit_in_context(&capability, &arguments, key, context.as_deref())
    }

    /// One Operation record, requesting bounded server-side output hydration (4 MiB).
    pub fn operation(&self, id: String) -> Result<OperationRecord> {
        self.inner.operation(&id)
    }

    /// One Operation record as stored in the journal (without server-side output hydration).
    pub fn operation_raw(&self, id: String) -> Result<OperationRecord> {
        self.inner.operation_raw(&id)
    }

    /// Follows one Operation's journal entries after `after`, until it settles.
    pub fn events(
        &self,
        operation: String,
        after: Option<String>,
        listener: Arc<dyn StreamListener>,
    ) -> Arc<Subscription> {
        views::spawn(
            self.inner.clone(),
            Target::Operation(operation),
            after,
            listener,
        )
    }

    /// Asks the daemon on the socket to give way to the build its symlink names next.
    pub fn give_way(&self) -> Result<Submission> {
        self.inner.give_way()
    }

    /// Streams a machine's raw output, its stack and build logs, from the kernel's
    /// raw-output channel `GET /v1/output/{machine}`: each `line`, `cursor` and `behind`
    /// frame to the listener, a `behind` frame read again from its cursors, an `error` frame
    /// or a refusal as the end, and `Sw-Delegation` when `query.delegation` names one.
    /// Keep-alive lines are skipped. It runs until the daemon ends it or `cancel`.
    pub fn output(
        &self,
        machine: String,
        query: OutputQuery,
        listener: Arc<dyn OutputListener>,
    ) -> Result<Arc<RawOutput>> {
        output::spawn(self.inner.clone(), machine, query, listener)
    }

    /// Resolves a running machine's preview URL for `port` through `POST /v1/preview/url`
    /// without persisting ephemeral launch tokens to the client store or daemon journal.
    pub fn preview_url(
        &self,
        machine: String,
        port: u16,
        instance: Option<String>,
    ) -> Result<PreviewUrl> {
        self.inner.preview_url(&machine, port, instance.as_deref())
    }

    /// Queries local + federated Plugged-In device seats (`GET /v1/devices/seats`) as JSON.
    pub fn devices_seats_json(&self) -> Result<String> {
        self.inner.devices_seats_json()
    }

    /// Starts 1-click federated mouse & keyboard sharing with `peer` on `edge` (`POST /v1/devices/share`).
    pub fn devices_share(
        &self,
        peer: String,
        edge: String,
        enable_clipboard: bool,
    ) -> Result<String> {
        self.inner.devices_share(&peer, &edge, enable_clipboard)
    }

    /// Stops an active device sharing session locally and on the remote peer (`POST /v1/devices/stop`).
    pub fn devices_stop(&self, peer: Option<String>, session_id: Option<String>) -> Result<String> {
        self.inner
            .devices_stop(peer.as_deref(), session_id.as_deref())
    }

    /// Routes focus to remote (`true`) or back to local (`false`) via `POST /v1/devices/focus`.
    pub fn devices_focus(&self, remote: bool) -> Result<String> {
        self.inner.devices_focus(remote)
    }

    /// Requests a native OS permission or reveals `Plugged-In Agent.app` via `POST /v1/devices/permission`.
    pub fn devices_permission(&self, kind: String) -> Result<String> {
        self.inner.devices_permission(&kind)
    }

    /// Starts 1-click federated screen sharing with `peer` (`POST /v1/devices/screen/start`).
    pub fn devices_screen_start(
        &self,
        peer: String,
        source_mode: String,
        allow_input: bool,
        viewer_node_id: Option<String>,
    ) -> Result<String> {
        self.inner
            .devices_screen_start(&peer, &source_mode, allow_input, viewer_node_id.as_deref())
    }

    /// Starts Seat Wire Protocol v2 dual-channel (`VO` + `VI`) federated screen sharing with `peer`
    /// (`POST /v1/devices/screen/start`).
    #[expect(
        clippy::too_many_arguments,
        reason = "UniFFI/Core surface passes v2 dual-channel pins and direction without nested structs"
    )]
    pub fn devices_screen_start_v2(
        &self,
        peer: String,
        source_mode: String,
        allow_input: bool,
        viewer_node_id: Option<String>,
        viewer_media_node_id: Option<String>,
        pin_scheme: Option<String>,
        direction: Option<String>,
    ) -> Result<String> {
        self.inner.devices_screen_start_v2(
            &peer,
            &source_mode,
            allow_input,
            viewer_node_id.as_deref(),
            viewer_media_node_id.as_deref(),
            pin_scheme.as_deref(),
            direction.as_deref(),
        )
    }

    /// Starts Seat Wire Protocol v2 dual-channel (`VO` + `VI`) federated screen sharing with
    /// `peer` and optional viewer `video_chroma` capabilities
    /// (`{"hevc_444_8": bool, "hevc_p010_10": bool}`) (`POST /v1/devices/screen/start`).
    #[expect(
        clippy::too_many_arguments,
        reason = "UniFFI/Core surface passes v2 dual-channel pins, direction and video_chroma without nested structs"
    )]
    pub fn devices_screen_start_v2_with_chroma(
        &self,
        peer: String,
        source_mode: String,
        allow_input: bool,
        viewer_node_id: Option<String>,
        viewer_media_node_id: Option<String>,
        pin_scheme: Option<String>,
        direction: Option<String>,
        video_chroma_json: Option<String>,
    ) -> Result<String> {
        self.inner.devices_screen_start_v2_with_chroma(
            &peer,
            &source_mode,
            allow_input,
            viewer_node_id.as_deref(),
            viewer_media_node_id.as_deref(),
            pin_scheme.as_deref(),
            direction.as_deref(),
            video_chroma_json.as_deref(),
        )
    }

    /// Stops an active screen-sharing session locally and on the remote peer (`POST /v1/devices/screen/stop`).
    pub fn devices_screen_stop(
        &self,
        peer: Option<String>,
        session_id: Option<String>,
    ) -> Result<String> {
        self.inner
            .devices_screen_stop(peer.as_deref(), session_id.as_deref())
    }

    /// Reads the read-only device diagnostics (`GET /v1/devices/status`) as the socket owner.
    pub fn devices_status_json(&self) -> Result<String> {
        self.inner.devices_status_json()
    }

    /// Reads the device diagnostics as a delegated run under `delegation`'s grant, with
    /// `Sw-Device-Scope: diagnostics:read`.
    pub fn devices_status_json_delegated(&self, delegation: String) -> Result<String> {
        self.inner.devices_status_json_delegated(&delegation)
    }

    /// Tells enrolled peers the host is going to sleep (`sleep`) or woke (`wake`), through
    /// `POST /v1/devices/presleep`.
    pub fn devices_presleep(&self, action: String, reason: Option<String>) -> Result<String> {
        self.inner.devices_presleep(&action, reason.as_deref())
    }

    /// Reads the host's live Tailscale status and key-expiry metadata (`GET /v1/host/tailscale/status`).
    pub fn host_tailscale_status_json(&self) -> Result<String> {
        self.inner.host_tailscale_status_json()
    }

    /// Triggers Tailscale LocalAPI `login-interactive` and returns the ephemeral `auth_url` JSON
    /// (`POST /v1/host/tailscale/reauth`).
    pub fn host_tailscale_reauth(&self) -> Result<String> {
        self.inner.host_tailscale_reauth()
    }

    /// Answers a waiting Operation's interaction for one attempt.
    pub fn answer(
        &self,
        operation: String,
        attempt: String,
        arguments: String,
    ) -> Result<Submission> {
        self.inner.answer(&operation, &attempt, &arguments)
    }

    /// Reverses a settled Operation through its capability's compensation.
    pub fn undo(&self, operation: String) -> Result<Submission> {
        self.inner.undo(&operation)
    }

    /// Moves an Operation in flight to the Generation `to` names, a JSON object.
    pub fn migrate(&self, operation: String, to: String) -> Result<Submission> {
        self.inner.migrate(&operation, &to)
    }

    /// Fails an Operation in flight, recording the consequence.
    pub fn abandon(&self, operation: String, consequence: String) -> Result<Submission> {
        self.inner.abandon(&operation, &consequence)
    }

    /// Asks a recurring Operation to run its next read now, as a View's refresh does.
    pub fn trigger(&self, operation: String) -> Result<Submission> {
        self.inner.trigger(&operation)
    }

    /// Requests a cancel; it stays requested until the Operation confirms it ended.
    pub fn cancel(&self, operation: String) -> Result<CancelStatus> {
        self.inner.cancel(&operation)
    }

    /// Reconciles every sent Intent by key at its recorded authority. Sends nothing.
    pub fn reconcile(&self) -> Result<Vec<ReconcileResult>> {
        self.inner.reconcile()
    }

    /// One persisted Intent, reconciled first when it is sent.
    pub fn lookup(&self, key: String) -> Result<Option<IntentRecord>> {
        self.inner.lookup(&key)
    }

    /// Every persisted Intent and draft, oldest first.
    pub fn intents(&self) -> Result<Vec<IntentRecord>> {
        self.inner.store().all()
    }

    /// Saves a draft: not an Intent, never sent until submitted.
    pub fn save_draft(
        &self,
        capability: String,
        arguments: String,
        key: Option<String>,
    ) -> Result<IntentRecord> {
        self.inner.save_draft(&capability, &arguments, key)
    }

    /// Discards a draft; false when the key names no draft.
    pub fn discard_draft(&self, key: String) -> Result<bool> {
        self.inner.store().delete_draft(&key)
    }
}

impl Core {
    /// Opens on the host's clock, or the system's when `None`, dialing the daemon through a
    /// Rust connector: the seam for a Rust host's own transport.
    pub fn with_transport(
        config: CoreConfig,
        clock: Option<Arc<dyn HostClock>>,
        connector: Arc<dyn StreamConnector>,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            inner: Inner::open_with(config, clock, Some(connector))?,
        }))
    }

    /// How many idle keep-alive connections the core holds for its unary requests.
    pub fn idle_connections(&self) -> usize {
        self.inner.session.idle_connections()
    }
}

/// The RFC 8785 canonical form of a JSON text.
#[uniffi::export]
pub fn canonical_json(text: String) -> Result<String> {
    Ok(sw_digest::canonicalize(&text)?)
}

/// The Forge Digest of a JSON text: `sha256:` and the hex SHA-256 of its canonical form.
#[uniffi::export]
pub fn json_digest(text: String) -> Result<String> {
    Ok(sw_digest::digest::<sw_digest::Payload>(&text)?.to_string())
}
