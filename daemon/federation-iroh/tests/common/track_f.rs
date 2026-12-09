//! Reusable in-process `sw-core` + `IrohCarrier` harness and fault-injection helpers for
//! Track F (`W4-04`) end-to-end mobile verification.
#![allow(dead_code, unreachable_pub)]

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_client_core::{
    ClientStream, CoreConfig, Frame, Interrupter, OperationRecord, RetryPolicy, StreamConnector,
    StreamListener, StreamState, ViewPage, default_config,
};
use sw_core::{Clock, Composer, Daemon, DriverConfig, Open, driver};
use sw_federation::{ClientDeviceStore, Federation, Listener};
use sw_federation_iroh::{
    CarrierOptions, IrohCarrier, PeerOwnerGrants, SovereignEndpointConfig, iroh_device_key,
};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, ContextId, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, Intent, IntentKey, KernelConfig, OperationState, Principal, Receipt, RngIds,
    SchemaDoc, Terminal, ViewDecl, ViewUpdate,
};
use sw_transport::{EnrollClientDeviceRequest, EnrolledClientDevice, Transport};

use crate::common;

pub const MOBILE_NOTE_CAP: &str = "test.mobile.note.v1";
pub const MOBILE_NOTES_VIEW: &str = "notes";
const NOTE_INPUT_SCHEMA: &str = r#"{"type":"object","required":["id","text"],"additionalProperties":false,"properties":{"id":{"type":"string"},"text":{"type":"string"}}}"#;
const NOTE_OUTPUT_SCHEMA: &str = r#"{"type":"object","properties":{"notes":{"type":"array"}}}"#;

#[derive(Debug)]
struct SystemDaemonClock;

impl Clock for SystemDaemonClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_second(1_765_152_000).expect("fixed test epoch")
    }

    fn sleep(
        &self,
        _for_duration: SignedDuration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(std::future::ready(()))
    }
}

struct RecordNoteExec {
    exec_count: Arc<AtomicUsize>,
}

impl Execute for RecordNoteExec {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let id = call
                .arguments
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    EffectError::new(
                        Code::Failed,
                        sw_kernel::Reason::new("SW_TEST_NOTE_INVALID"),
                        "missing string id",
                    )
                })?
                .to_owned();
            let text = call
                .arguments
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    EffectError::new(
                        Code::Failed,
                        sw_kernel::Reason::new("SW_TEST_NOTE_INVALID"),
                        "missing string text",
                    )
                })?
                .to_owned();
            let seq = self.exec_count.fetch_add(1, Ordering::SeqCst) + 1;
            let mut output = Map::new();
            output.insert(
                "notes".into(),
                json!([{
                    "key": id,
                    "id": id,
                    "text": text,
                    "exec": seq,
                }]),
            );
            Ok(Receipt {
                provider: "test".into(),
                native: json!({"exec": seq}),
                output,
                summary: format!("recorded note {id}"),
                resource_generation: None,
            })
        })
    }
}

pub struct TrackFDaemon {
    pub daemon: Daemon,
    pub client_devices: Arc<ClientDeviceStore>,
    pub carrier: Option<IrohCarrier>,
    pub exec_count: Arc<AtomicUsize>,
    thread: Option<std::thread::JoinHandle<sw_core::Exit>>,
    _dir: tempfile::TempDir,
}

impl TrackFDaemon {
    pub async fn start(seed: u64) -> Self {
        Self::start_with_seats(seed, None).await
    }

    pub async fn start_with_seats(
        seed: u64,
        device_seats: Option<Arc<dyn sw_transport::DeviceSeats>>,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut composer = Composer::new();
        composer.adapter("test");

        let fed = Arc::new(Federation::new(
            composer.daemon(),
            None,
            Listener::off(),
            None,
            Vec::new(),
        ));
        sw_federation::register(&mut composer, &fed).expect("register federation");

        let exec_count = Arc::new(AtomicUsize::new(0));
        let note_cap = CapabilityName::new(MOBILE_NOTE_CAP).expect("valid cap name");
        let mut decl = CapabilityDecl::new(
            note_cap.clone(),
            SchemaDoc::parse(NOTE_INPUT_SCHEMA).expect("valid input schema"),
            SchemaDoc::parse(NOTE_OUTPUT_SCHEMA).expect("valid output schema"),
            Effect::IdempotentWrite(Arc::new(RecordNoteExec {
                exec_count: Arc::clone(&exec_count),
            })),
            "test",
        );
        decl.publishes = vec![MOBILE_NOTES_VIEW.into(), "operation".into()];
        composer.capability(decl);

        let mut notes_view = ViewDecl::new(
            FoldSpec {
                view: MOBILE_NOTES_VIEW.into(),
                key: "/key".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            note_cap.clone(),
            "/notes",
        );
        notes_view
            .updates
            .push(ViewUpdate::rows(note_cap, "/notes"));
        composer.fold(notes_view);

        let comp = composer.compose(1).expect("compose");
        let store_path = dir.path().join("swd.db");
        let started = driver::open(
            &comp,
            Open {
                path: &store_path,
                policy: common::allow_all_policy(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(seed)),
                clock: Arc::new(SystemDaemonClock),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open driver");

        let tick = Arc::new(AtomicI64::new(0));
        let devices_path = sw_federation::client_devices::path_beside(&store_path);
        let client_devices = Arc::new(
            ClientDeviceStore::open(
                &devices_path,
                Arc::new(move || {
                    let n = tick.fetch_add(1, Ordering::SeqCst);
                    Timestamp::from_second(1_765_152_000)
                        .expect("fixed test epoch")
                        .checked_add(SignedDuration::from_secs(n))
                        .expect("timestamp add")
                }),
            )
            .expect("open client device store"),
        );

        let allowed_contexts = sw_transport::AllowedContexts::new(Some(
            ["work", "personal"]
                .into_iter()
                .map(|c| c.parse().expect("valid context"))
                .collect(),
        ));
        let mut transport =
            Transport::new(started.daemon.clone())
                .with_fleet(Arc::clone(&fed) as Arc<dyn sw_transport::Fleet>)
                .with_client_devices(
                    Arc::clone(&client_devices) as Arc<dyn sw_transport::ClientDevices>
                )
                .with_shared_allowed_contexts(allowed_contexts);
        if let Some(seats) = device_seats {
            let hook_seats = Arc::clone(&seats);
            let rt = tokio::runtime::Handle::current();
            client_devices.on_device_revoked(Arc::new(move |dev| {
                let hook_seats = Arc::clone(&hook_seats);
                let device_id = dev.device_id.clone();
                rt.spawn(async move {
                    let _ = hook_seats.revoke_client_device(device_id).await;
                });
            }));
            transport = transport.with_device_seats(seats);
        }
        let remote_client_router = sw_transport::remote_client_app(
            transport,
            Arc::clone(&client_devices) as Arc<dyn sw_transport::ClientDevices>,
        );

        let carrier = IrohCarrier::start(
            CarrierOptions {
                endpoint: SovereignEndpointConfig::loopback_server(),
                max_streams_per_peer: 128,
                ..CarrierOptions::default()
            },
            Arc::clone(&fed),
            Some(Arc::clone(&client_devices)),
            Some(remote_client_router),
            Arc::new(PeerOwnerGrants::new()),
        )
        .await
        .expect("start sovereign iroh carrier");

        Self {
            daemon: started.daemon,
            client_devices,
            carrier: Some(carrier),
            exec_count,
            thread: Some(started.thread),
            _dir: dir,
        }
    }

    pub fn carrier(&self) -> &IrohCarrier {
        self.carrier.as_ref().expect("carrier running")
    }

    pub fn enroll_mobile(
        &self,
        endpoint_id: iroh::EndpointId,
        contexts: &[&str],
    ) -> EnrolledClientDevice {
        let allowed_contexts: BTreeSet<ContextId> = contexts
            .iter()
            .map(|c| c.parse().expect("valid context"))
            .collect();
        self.client_devices
            .enroll(EnrollClientDeviceRequest {
                device_id: None,
                device_key: iroh_device_key(endpoint_id),
                principal: Some(Principal::Person("alice@example.com".into())),
                login_or_owner_grant: "owner_grant:alice@example.com".into(),
                allowed_contexts,
                device_label: "Alice Mobile (No Tailscale)".into(),
            })
            .expect("enroll mobile client device")
    }

    pub async fn submit_local_note(
        &self,
        key: &str,
        id: &str,
        text: &str,
        context: &str,
    ) -> String {
        let intent = Intent {
            principal: Principal::Person("alice@example.com".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("valid key"),
            capability: CapabilityName::new(MOBILE_NOTE_CAP).expect("valid cap"),
            arguments: json!({ "id": id, "text": text }),
            expires: None,
            preconditions: Vec::new(),
            context: context.parse().expect("valid context"),
        };
        let submitted = self.daemon.submit(intent).await.expect("submit local note");
        let op_id = submitted.operation();
        let mut rx = self.daemon.feed().changes();
        loop {
            if let Ok(Some(read)) = self.daemon.operation(op_id).await
                && matches!(read.record.state, OperationState::Settled(_))
            {
                assert_eq!(
                    read.record.state,
                    OperationState::Settled(Terminal::Succeeded)
                );
                return op_id.to_string();
            }
            let _ = rx.changed().await;
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(carrier) = self.carrier.take() {
            carrier.shutdown().await;
        }
        self.daemon.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Fault-injecting `StreamConnector` wrapper for deterministic mid-flight response loss:
/// forwards the real `POST /v1/intents` request over the real `iroh` QUIC stream, waits for
/// the daemon's real HTTP response to begin arriving, then discards it and returns
/// `ConnectionReset` before `sw-client-core` sees any response bytes.
pub struct DropNextPostResponseConnector {
    inner: Arc<dyn StreamConnector>,
    armed: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
}

impl DropNextPostResponseConnector {
    pub fn new(inner: Arc<dyn StreamConnector>) -> (Arc<Self>, Arc<AtomicBool>, Arc<AtomicBool>) {
        let armed = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let wrapper = Arc::new(Self {
            inner,
            armed: Arc::clone(&armed),
            dropped: Arc::clone(&dropped),
        });
        (wrapper, armed, dropped)
    }
}

impl StreamConnector for DropNextPostResponseConnector {
    fn connect(&self, timeout: Duration) -> io::Result<Box<dyn ClientStream>> {
        let stream = self.inner.connect(timeout)?;
        Ok(Box::new(DropPostResponseStream {
            inner: stream,
            armed: Arc::clone(&self.armed),
            dropped: Arc::clone(&self.dropped),
            saw_post_intent: false,
            write_head: Vec::new(),
        }))
    }

    fn endpoint(&self) -> String {
        self.inner.endpoint()
    }
}

struct DropPostResponseStream {
    inner: Box<dyn ClientStream>,
    armed: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
    saw_post_intent: bool,
    write_head: Vec<u8>,
}

impl Read for DropPostResponseStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.saw_post_intent
            && self
                .armed
                .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            let mut discard = [0u8; 64];
            let _ = self.inner.read(&mut discard);
            self.dropped.store(true, Ordering::SeqCst);
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "simulated mobile network drop after POST /v1/intents submission",
            ));
        }
        self.inner.read(buf)
    }
}

impl Write for DropPostResponseStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.write_head.len() < 64 {
            let take = (64 - self.write_head.len()).min(buf.len());
            self.write_head.extend_from_slice(&buf[..take]);
            if self.write_head.starts_with(b"POST /v1/intents ") {
                self.saw_post_intent = true;
            }
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl ClientStream for DropPostResponseStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }

    fn interrupter(&self) -> io::Result<Interrupter> {
        self.inner.interrupter()
    }

    fn idle_alive(&mut self) -> bool {
        self.inner.idle_alive()
    }
}

#[derive(Default)]
pub struct RecordingState {
    pub frames: Vec<Frame>,
    pub snapshots: Vec<ViewPage>,
    pub states: Vec<(Instant, StreamState)>,
}

pub struct RecordingListener {
    inner: Mutex<RecordingState>,
    cv: Condvar,
}

impl RecordingListener {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(RecordingState::default()),
            cv: Condvar::new(),
        })
    }

    pub fn wait_until<F>(&self, timeout: Duration, mut pred: F) -> bool
    where
        F: FnMut(&RecordingState) -> bool,
    {
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): Condvar wait deadline on blocking SSE thread
        let deadline = Instant::now() + timeout;
        let mut guard = self.inner.lock().unwrap();
        while !pred(&guard) {
            // ast-grep-ignore: no-real-time-in-test-files -- ok(time): Condvar remaining wait computation
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let (g, res) = self.cv.wait_timeout(guard, remaining).unwrap();
            guard = g;
            if res.timed_out() && !pred(&guard) {
                return false;
            }
        }
        true
    }
}

impl StreamListener for RecordingListener {
    fn on_frame(&self, frame: Frame) {
        let mut g = self.inner.lock().unwrap();
        g.frames.push(frame);
        self.cv.notify_all();
    }

    fn on_snapshot(&self, page: ViewPage) {
        let mut g = self.inner.lock().unwrap();
        g.snapshots.push(page);
        self.cv.notify_all();
    }

    fn on_operation(&self, _operation: OperationRecord) {
        self.cv.notify_all();
    }

    fn on_state(&self, state: StreamState) {
        let mut g = self.inner.lock().unwrap();
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): stamps SSE transition instant for post-revocation assertion
        g.states.push((Instant::now(), state));
        self.cv.notify_all();
    }
}

pub fn mobile_core_config(store_path: &std::path::Path) -> CoreConfig {
    let mut cfg = default_config(
        "iroh://mobile-wan-no-tailscale".into(),
        store_path.display().to_string(),
        "ios-mobile".into(),
    );
    cfg.request_timeout_ms = 5_000;
    cfg.liveness_ms = 30_000;
    cfg.retry = RetryPolicy {
        base_ms: 50,
        cap_ms: 500,
        stable_ms: 5_000,
    };
    cfg
}

pub fn extract_notes(rows: &[Value]) -> BTreeSet<(String, String)> {
    rows.iter()
        .filter_map(|row| {
            let body = row.get("current").unwrap_or(row);
            let id = body
                .get("id")
                .or_else(|| row.get("key"))
                .and_then(Value::as_str)?
                .to_owned();
            let text = body.get("text").and_then(Value::as_str)?.to_owned();
            Some((id, text))
        })
        .collect()
}
