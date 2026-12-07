//! The shared state behind a `Core`: configuration, store, session, retry owner, and the
//! records the six calls return. Intents, Views and Operations are in their own modules as
//! methods on `Inner`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock, Weak};
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde_json::Value;
use sw_contract::{Operation, OperationState};

use crate::error::{CoreError, Result};
use crate::runtime::{HostClock, RandomJitter, Runtime, SystemClock};
use crate::session::{RetryOwner, RetryPolicy, Session};
use crate::sse::Frame;
use crate::store::{IntentRecord, Store};
use crate::transport::{Interrupter, StreamConnector, UnixStreamConnector};

/// How a host opens a core.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CoreConfig {
    /// The daemon's socket: `~/.local/state/somewhere/sw-api.sock` on a desktop.
    pub socket_path: String,
    /// The client's own SQLite file, which the host places in its container.
    pub store_path: String,
    /// The client's name, the prefix of the Intent keys it makes, such as `mac-app`.
    pub client: String,
    /// The principal the Intents name. The daemon binds the socket peer anyway, so a local
    /// client leaves it out.
    pub principal: Option<String>,
    /// How long the authority keeps an Intent's receipt: its `expires`. Seven days.
    pub receipt_ttl_ms: u64,
    /// Bounds a request's connect, write and each read.
    pub request_timeout_ms: u64,
    /// How long a stream may stay silent before a fresh request checks the daemon.
    pub liveness_ms: u64,
    pub retry: RetryPolicy,
    /// Seeds the jitter and key generators, for a replay that must repeat exactly.
    pub seed: Option<u64>,
}

/// A configuration with the plan's defaults.
#[uniffi::export]
pub fn default_config(socket_path: String, store_path: String, client: String) -> CoreConfig {
    CoreConfig {
        socket_path,
        store_path,
        client,
        principal: None,
        receipt_ttl_ms: 7 * 24 * 3600 * 1000,
        request_timeout_ms: 10_000,
        liveness_ms: 45_000,
        retry: RetryPolicy::default(),
        seed: None,
    }
}

/// What a submission's answer says, as the UI distinguishes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Outcome {
    /// Nothing left the client: the connection was never made.
    NotSubmitted,
    /// The request may have arrived and no answer did: look it up by key at its authority.
    UnknownAcceptance,
    /// The authority named the Operation.
    Accepted,
    /// The authority cannot settle it by key, or another daemon answers on the socket.
    ReconciliationRequired,
    /// The authority refused it, or holds no such key: nothing ran.
    Refused,
}

/// Why reconciliation is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ReconcileReason {
    /// A different daemon answers on the socket; a retry never goes to it.
    OtherAuthority,
    /// The authority's receipt for the key has expired.
    ReceiptExpired,
    /// The authority's epoch changed since the Intent was sent.
    EpochChanged,
}

/// The daemon's refusal, its `ErrorResponse` body kept for the typed decode.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Refusal {
    pub status: u16,
    pub code: String,
    pub reason: Option<String>,
    pub message: String,
    pub hint: Option<String>,
    pub body: String,
}

/// One Operation record. `body` is the contract's `Operation` JSON for the host's
/// generated types; the fields beside it are what the core itself reads.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OperationRecord {
    pub id: String,
    pub state: String,
    pub cursor: Option<String>,
    pub capability: Option<String>,
    pub authority: Option<String>,
    pub epoch: Option<i64>,
    pub cancel_requested: bool,
    /// succeeded, failed, cancelled, faulted or outcome_unknown.
    pub terminal: bool,
    pub body: String,
}

/// A submission's result: the persisted Intent and what its answer said.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Submission {
    pub intent: IntentRecord,
    pub outcome: Outcome,
    /// True when the authority accepted a new Operation now (202).
    pub new_operation: bool,
    pub reason: Option<ReconcileReason>,
    pub operation: Option<OperationRecord>,
    pub refusal: Option<Refusal>,
}

/// One row's reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReconcileResult {
    pub intent: IntentRecord,
    pub outcome: Outcome,
    pub reason: Option<ReconcileReason>,
}

/// A cancel and where it stands: the Intent is `accepted` while the cancel is requested
/// and `settled` once the Operation's record or journal confirms it ended.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CancelStatus {
    pub intent: IntentRecord,
    pub outcome: Outcome,
    pub operation: Option<OperationRecord>,
    pub refusal: Option<Refusal>,
}

/// One View page.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ViewPage {
    pub name: String,
    /// The contract's `View` JSON.
    pub body: String,
    pub cursor: Option<String>,
    /// The fold's digest: the View's projection Generation.
    pub fold: Option<String>,
    /// The cursor for the next page, when the budget cut rows.
    pub continuation: Option<String>,
    /// True when the daemon was unreachable and this is the cached page.
    pub cached: bool,
    /// How old the page is.
    pub age_ms: u64,
}

/// Where a subscription stands.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum StreamState {
    Connected { after: Option<String> },
    Reconnecting { delay_ms: u64, attempt: u32 },
    Ended { reason: String },
}

/// What a subscription calls. The core calls it from its own thread.
#[uniffi::export(with_foreign)]
pub trait StreamListener: Send + Sync {
    /// One journal entry frame.
    fn on_frame(&self, frame: Frame);
    /// A View page: the first read, or a re-read a resnapshot frame asked for.
    fn on_snapshot(&self, page: ViewPage);
    /// The Operation record an Operation stream re-read after a resnapshot frame.
    fn on_operation(&self, operation: OperationRecord);
    fn on_state(&self, state: StreamState);
}

/// A running subscription. It is active until cancelled; a host cancels it when nothing
/// observes it and subscribes again from `cursor` later.
#[derive(Debug, uniffi::Object)]
pub struct Subscription {
    pub(crate) shared: Arc<StreamShared>,
    pub(crate) thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

#[uniffi::export]
impl Subscription {
    /// Stops the stream and waits for its thread.
    pub fn cancel(&self) {
        self.shared.cancel();
        if let Some(thread) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = thread.join();
        }
    }

    /// The cursor to resume after.
    pub fn cursor(&self) -> Option<String> {
        self.shared
            .cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_active(&self) -> bool {
        !self.shared.cancelled.load(Ordering::SeqCst)
            && self
                .thread
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|t| !t.is_finished())
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.shared.cancel();
    }
}

/// What a stream thread and its handle share.
#[derive(Debug, Default)]
pub struct StreamShared {
    pub cancelled: AtomicBool,
    cancel_state: Mutex<bool>,
    cancel_cv: Condvar,
    /// Shuts the live connection down, whatever transport carries it.
    pub interrupt: Mutex<Option<Interrupter>>,
    pub cursor: Mutex<Option<String>>,
}

impl StreamShared {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        {
            let mut cancelled = self.cancel_state.lock().unwrap_or_else(|e| e.into_inner());
            *cancelled = true;
        }
        self.cancel_cv.notify_all();
        self.interrupt();
    }

    /// Waits up to `delay`, waking immediately when [`StreamShared::cancel`] is called.
    /// Returns `true` if cancelled.
    pub fn wait_timeout(&self, delay: Duration) -> bool {
        let guard = self.cancel_state.lock().unwrap_or_else(|e| e.into_inner());
        if *guard {
            return true;
        }
        if delay.is_zero() {
            return false;
        }
        let (guard, _) = self
            .cancel_cv
            .wait_timeout_while(guard, delay, |cancelled| !*cancelled)
            .unwrap_or_else(|e| e.into_inner());
        *guard
    }

    /// Shuts the live connection down so a blocked read returns.
    pub fn interrupt(&self) {
        if let Some(interrupt) = self
            .interrupt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            interrupt.interrupt();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// A registry read: input schema digests by capability, for one daemon and epoch.
#[derive(Debug)]
pub struct RegistryCache {
    pub daemon: String,
    pub epoch: Option<i64>,
    pub schema_in: HashMap<String, String>,
}

#[derive(Debug)]
pub struct Inner {
    pub cfg: CoreConfig,
    pub runtime: Runtime,
    pub store: Mutex<Store>,
    pub session: Session,
    pub retry: RetryOwner,
    pub registry: Mutex<Option<RegistryCache>>,
    /// Schema documents checked against their digest.
    pub schemas: Mutex<HashMap<String, Value>>,
    pub streams: Mutex<Vec<Weak<StreamShared>>>,
    /// Set while a reconciliation runs, so its own requests do not start another.
    pub reconciling: AtomicBool,
    /// Keys of Intents currently being transmitted in this process so concurrent
    /// `reconcile()` calls never treat an actively in-flight Intent as lost.
    pub in_flight: Mutex<HashSet<String>>,
    /// Active non-default Context sent as `X-Sw-Context`.
    pub context: RwLock<Option<String>>,
    /// Whether overview Views and their streams request `X-Sw-All-Contexts: 1`.
    pub all_contexts: AtomicBool,
    keys: Mutex<StdRng>,
}

impl Inner {
    pub fn open_system(cfg: CoreConfig) -> Result<Arc<Self>> {
        Self::open_with(cfg, None, None)
    }

    pub fn open(cfg: CoreConfig, clock: Arc<dyn HostClock>) -> Result<Arc<Self>> {
        Self::open_with(cfg, Some(clock), None)
    }

    /// Opens on the host's clock, or the system's when `None`, dialing through `connector`,
    /// or the Unix socket `cfg.socket_path` names when `None`.
    pub fn open_with(
        cfg: CoreConfig,
        clock: Option<Arc<dyn HostClock>>,
        connector: Option<Arc<dyn StreamConnector>>,
    ) -> Result<Arc<Self>> {
        let system_clock = clock.is_none();
        let clock = clock.unwrap_or_else(|| Arc::new(SystemClock));
        if cfg.client.is_empty() || !valid_key(&cfg.client) {
            return Err(CoreError::Invalid {
                detail: format!(
                    "client name {:?} must be a key prefix: letters, digits, '.', '_' or '-'",
                    cfg.client
                ),
            });
        }
        let runtime = Runtime {
            clock,
            jitter: Arc::new(RandomJitter::new(cfg.seed)),
            system_clock,
        };
        let store = Store::open(&PathBuf::from(&cfg.store_path))?;
        let connector = connector
            .unwrap_or_else(|| Arc::new(UnixStreamConnector::new(PathBuf::from(&cfg.socket_path))));
        let session = Session::with_connector(
            connector,
            Duration::from_millis(cfg.request_timeout_ms.max(1)),
        );
        let keys = match cfg.seed {
            Some(seed) => StdRng::seed_from_u64(seed ^ 0x6b65_7973),
            None => rand::make_rng::<StdRng>(),
        };
        Ok(Arc::new(Self {
            retry: RetryOwner::new(cfg.retry, runtime.clone()),
            cfg,
            runtime,
            store: Mutex::new(store),
            session,
            registry: Mutex::new(None),
            schemas: Mutex::new(HashMap::new()),
            streams: Mutex::new(Vec::new()),
            reconciling: AtomicBool::new(false),
            in_flight: Mutex::new(HashSet::new()),
            context: RwLock::new(None),
            all_contexts: AtomicBool::new(false),
            keys: Mutex::new(keys),
        }))
    }

    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn now(&self) -> i64 {
        self.runtime.now_ms()
    }

    /// A fresh Intent key: the client's name and 64 random bits.
    pub fn new_key(&self) -> String {
        let bits: u64 = self.keys.lock().unwrap_or_else(|e| e.into_inner()).random();
        format!("{}-{bits:016x}", self.cfg.client)
    }

    /// Records a request that reached the daemon and was answered; after failures that is
    /// a reconnection, and sent Intents are reconciled.
    pub fn answered(&self) {
        if self.retry.succeeded() && !self.reconciling.load(Ordering::SeqCst) {
            tracing::info!("reconnected to swd; reconciling sent Intents");
            if let Err(e) = self.reconcile() {
                tracing::warn!(error = %e, "reconciliation after reconnecting failed");
            }
        }
    }

    /// Interrupts every live stream, so each reconnects through the retry owner.
    pub fn interrupt_streams(&self) {
        let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        streams.retain(|s| s.strong_count() > 0);
        for s in streams.iter().filter_map(Weak::upgrade) {
            s.interrupt();
        }
    }
}

/// An Intent key the daemon and a file name both take: 1 to 128 of letters, digits, `.`,
/// `_` and `-`, starting with a letter or digit.
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key.as_bytes()[0].is_ascii_alphanumeric()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The terminal Operation states.
pub fn terminal(state: OperationState) -> bool {
    match state {
        OperationState::Succeeded
        | OperationState::Failed
        | OperationState::Cancelled
        | OperationState::Faulted
        | OperationState::OutcomeUnknown => true,
        OperationState::Accepted
        | OperationState::Running
        | OperationState::Waiting
        | OperationState::Completing => false,
    }
}

/// A body the contract describes, decoded into its generated type.
pub fn decode<T: serde::de::DeserializeOwned>(what: &str, body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|e| CoreError::Protocol {
        detail: format!("an answer that is not the contract's {what}: {e}"),
    })
}

/// An Operation record from its contract JSON.
pub fn operation_record(body: String) -> Result<OperationRecord> {
    let op: Operation = decode("Operation", body.as_bytes())?;
    Ok(OperationRecord {
        terminal: terminal(op.state),
        id: op.id.into(),
        state: op.state.to_string(),
        cursor: Some(op.cursor.into()),
        capability: Some(op.capability.into()),
        authority: Some(op.authority.daemon.into()),
        epoch: i64::try_from(op.authority.epoch.get()).ok(),
        cancel_requested: op.cancel_requested,
        body,
    })
}

/// RFC 3339 in UTC, to the second, from Unix milliseconds.
pub fn rfc3339(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Unix milliseconds from RFC 3339 in UTC (`Z`), seconds and an optional fraction.
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let text = text.strip_suffix('Z')?;
    let (date, time) = text.split_once('T')?;
    let mut d = date.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (year, month, day) = (d.next()??, d.next()??, d.next()??);
    let (clock, fraction) = time.split_once('.').unwrap_or((time, ""));
    let mut t = clock.splitn(3, ':').map(|p| p.parse::<i64>().ok());
    let (h, m, s) = (t.next()??, t.next()??, t.next()??);
    let ms = if fraction.is_empty() {
        0
    } else {
        format!("{fraction:0<3}")[..3].parse::<i64>().ok()?
    };
    // days_from_civil.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 86_400 + h * 3600 + m * 60 + s) * 1000) + ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_round_trip() {
        let ms = parse_rfc3339("2026-11-03T15:00:00Z").unwrap();
        assert_eq!(rfc3339(ms), "2026-11-03T15:00:00Z");
        assert_eq!(rfc3339(ms + 7 * 86_400_000), "2026-11-10T15:00:00Z");
        assert_eq!(
            parse_rfc3339("2026-11-03T15:07:11.012Z").unwrap() - ms,
            431_012
        );
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn keys_are_checked() {
        assert!(valid_key("phone-1-start-int-9313"));
        assert!(!valid_key("-x"));
        assert!(!valid_key("a/b"));
        assert!(!valid_key(&"k".repeat(129)));
    }

    #[test]
    fn the_operation_sample_reads() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contract/samples/kernel-operation-start-settled.json"
        );
        let body = std::fs::read_to_string(path).unwrap();
        let op = operation_record(body).unwrap();
        assert!(op.id.starts_with("op_"));
        assert!(op.terminal);
        assert_eq!(op.epoch, Some(1));
    }
}
