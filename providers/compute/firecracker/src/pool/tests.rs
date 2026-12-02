//! The pool and its calls against in-process guests: a v2 guest that can hang up on a chosen
//! call, a v1 guest that refuses the session, a fake `sw-machined` that carries a session
//! over its chunked HTTP stream (including `expected_attempt_id` binding and `409
//! launch_changed`), shared failing handshakes, deadline enforcement, release-based idle
//! expiry, and teardown barriers.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, Condvar};
use std::thread::JoinHandle;

use sw_compute::reason;
use sw_guest_protocol::client::{ChunkedReader, ChunkedWriter};
use sw_guest_protocol::frame;
use sw_guest_protocol::mux::CallError;
use sw_guest_protocol::v2::{self, Assembler, CALL, RESULT};
use sw_guest_protocol::wire::{
    Edit, EditOp, PatchRequest, PatchResponse, ReadRequest, ReadResponse, Wire,
};

use super::dial::speaks_v1_only;
use super::*;
use crate::workspace_fs::{Outcome, Target, exchange};

impl MuxPool {
    pub(crate) fn with_idle(mut self, idle: SignedDuration) -> Self {
        self.idle = idle;
        self
    }

    pub(crate) fn try_lease_warm(
        &self,
        machine_id: &str,
    ) -> Result<Option<SessionLease>, PoolError> {
        self.try_lease_warm_matching(machine_id, None)
    }
}

/// How one guest connection behaves.
#[derive(Clone, Copy)]
struct Behaviour {
    v1: bool,
    /// Hang up, without a reply, on a call to this method on the first connection.
    hang_up_on: Option<&'static str>,
}

/// Serves one session: answers `fs.read` with the connection's index as `total_bytes` and
/// `fs.patch` as applied, recording each call's method.
fn serve(
    mut reader: impl Read,
    mut writer: impl Write,
    behaviour: Behaviour,
    index: usize,
    calls: &Mutex<Vec<String>>,
) {
    let Ok((frame::REQUEST, _)) = frame::read_frame(&mut reader) else {
        return;
    };
    if behaviour.v1 {
        let _ = frame::write_frame(
            &mut writer,
            frame::FAILURE,
            b"unsupported guest protocol or method",
        );
        return;
    }
    let ready = v2::encode_ready("test", b"boot", v2::CAPABILITIES);
    if frame::write_frame(&mut writer, frame::READY, &ready).is_err() || writer.flush().is_err() {
        return;
    }
    let mut assembler = Assembler::new();
    while let Ok((header, data)) = v2::read_frame(&mut reader) {
        let Ok(Some((stream, CALL, data))) = assembler.push(header, data) else {
            continue;
        };
        let call = v2::decode_call(&data).unwrap();
        locked(calls).push(call.method.clone());
        if index == 0 && behaviour.hang_up_on == Some(call.method.as_str()) {
            return;
        }
        let reply = match call.method.as_str() {
            "fs.patch" => PatchResponse {
                applied: true,
                ..PatchResponse::default()
            }
            .encode(),
            _ => ReadResponse {
                total_bytes: index as u64,
                ..ReadResponse::default()
            }
            .encode(),
        };
        if v2::write_message(&mut writer, stream, RESULT, &reply).is_err()
            || writer.flush().is_err()
        {
            return;
        }
    }
}

/// Dials in-process guests over socket pairs.
struct FakeDial {
    behaviour: Behaviour,
    dials: AtomicUsize,
    calls: Arc<Mutex<Vec<String>>>,
    guests: Mutex<Vec<JoinHandle<()>>>,
}

impl FakeDial {
    fn new(behaviour: Behaviour) -> Arc<Self> {
        Arc::new(Self {
            behaviour,
            dials: AtomicUsize::new(0),
            calls: Arc::default(),
            guests: Mutex::default(),
        })
    }

    /// Waits for every guest connection to end: each one the pool dropped has closed.
    fn join_guests(&self) {
        for guest in std::mem::take(&mut *locked(&self.guests)) {
            guest.join().unwrap();
        }
    }
}

impl Dial for Arc<FakeDial> {
    fn dial(&self, _key: &BootKey, user: &str, _timeout: Duration) -> Result<MuxClient, DialError> {
        let index = self.dials.fetch_add(1, Ordering::SeqCst);
        let (host, guest) =
            UnixStream::pair().map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))?;
        let (behaviour, calls) = (self.behaviour, Arc::clone(&self.calls));
        let reader = guest
            .try_clone()
            .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))?;
        locked(&self.guests).push(std::thread::spawn(move || {
            serve(reader, guest, behaviour, index, &calls);
        }));
        let mut reader = host
            .try_clone()
            .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))?;
        let mut writer = host
            .try_clone()
            .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))?;
        let ready = MuxClient::handshake(
            &mut reader,
            &mut writer,
            &MuxClient::session_request(user, ""),
        )
        .map_err(|err| match err {
            CallError::Unsupported(msg) if speaks_v1_only(&msg) => DialError::V1Only,
            CallError::Timeout => DialError::Pool(PoolError::Timeout),
            other => DialError::Pool(PoolError::Transport(other.to_string())),
        })?;
        MuxClient::from_parts(
            reader,
            writer,
            ready,
            Some(Box::new(move || {
                let _ = host.shutdown(Shutdown::Both);
            })),
        )
        .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))
    }
}

fn pool_of(dial: Box<dyn Dial>) -> (Arc<MuxPool>, Arc<sw_compute::ManualClock>) {
    let clock = Arc::new(sw_compute::ManualClock::new(
        "2026-11-26T09:00:00Z".parse().unwrap(),
    ));
    (Arc::new(MuxPool::new(dial, clock.clone())), clock)
}

fn key(boot: &str) -> BootKey {
    BootKey {
        machine_id: "face0000000000000000000000000078".into(),
        boot: boot.into(),
    }
}

fn target(boot: &str) -> Target {
    Target {
        key: key(boot),
        user: "dev".into(),
        name: "int-1".into(),
    }
}

fn read_call(
    pool: &Arc<MuxPool>,
    boot: &str,
) -> Result<Outcome<ReadResponse>, sw_compute::ProviderError> {
    exchange(
        pool,
        &target(boot),
        &ReadRequest::default(),
        Duration::from_secs(10),
        true,
    )
}

fn total(outcome: Outcome<ReadResponse>) -> u64 {
    match outcome {
        Outcome::Reply(reply) => reply.total_bytes,
        Outcome::Fallback => panic!("the call fell back"),
    }
}

const V2: Behaviour = Behaviour {
    v1: false,
    hang_up_on: None,
};

#[test]
fn concurrent_calls_share_one_warm_session() {
    let dial = FakeDial::new(V2);
    let (pool, _) = pool_of(Box::new(Arc::clone(&dial)));
    let callers: Vec<_> = (0..16)
        .map(|_| {
            let pool = Arc::clone(&pool);
            std::thread::spawn(move || total(read_call(&pool, "attempt-1").unwrap()))
        })
        .collect();
    for caller in callers {
        assert_eq!(
            caller.join().unwrap(),
            0,
            "every call used the first session"
        );
    }
    assert_eq!(dial.dials.load(Ordering::SeqCst), 1);
    assert_eq!(locked(&dial.calls).len(), 16);
    drop(pool);
    dial.join_guests();
}

#[test]
fn a_v1_guest_is_remembered_for_its_boot_and_served_by_the_fallback() {
    let dial = FakeDial::new(Behaviour {
        v1: true,
        hang_up_on: None,
    });
    let (pool, _) = pool_of(Box::new(Arc::clone(&dial)));
    for _ in 0..3 {
        assert!(matches!(
            read_call(&pool, "attempt-1").unwrap(),
            Outcome::Fallback
        ));
    }
    assert_eq!(
        dial.dials.load(Ordering::SeqCst),
        1,
        "v1 is cached per boot"
    );
    assert!(matches!(
        read_call(&pool, "attempt-2").unwrap(),
        Outcome::Fallback
    ));
    assert_eq!(
        dial.dials.load(Ordering::SeqCst),
        2,
        "a new boot is asked again"
    );
    assert_eq!(pool.live(), 0);
    dial.join_guests();
}

#[test]
fn a_read_whose_connection_ended_is_sent_once_more_on_a_new_session() {
    let dial = FakeDial::new(Behaviour {
        v1: false,
        hang_up_on: Some("fs.read"),
    });
    let (pool, _) = pool_of(Box::new(Arc::clone(&dial)));
    assert_eq!(
        total(read_call(&pool, "attempt-1").unwrap()),
        1,
        "answered by the second session"
    );
    assert_eq!(dial.dials.load(Ordering::SeqCst), 2);
    assert_eq!(*locked(&dial.calls), ["fs.read", "fs.read"]);
    drop(pool);
    dial.join_guests();
}

#[test]
fn a_patch_whose_connection_ended_is_never_sent_again() {
    let dial = FakeDial::new(Behaviour {
        v1: false,
        hang_up_on: Some("fs.patch"),
    });
    let (pool, _) = pool_of(Box::new(Arc::clone(&dial)));
    let patch = PatchRequest {
        root: "work".into(),
        edits: vec![Edit {
            path: "a.txt".into(),
            expected_sha256: None,
            op: EditOp::DeleteFile,
        }],
        ..PatchRequest::default()
    };
    let lost = exchange(
        &pool,
        &target("attempt-1"),
        &patch,
        Duration::from_secs(10),
        false,
    );
    let Err(error) = lost else {
        panic!("a lost patch was answered");
    };
    assert!(error.to_string().contains("may have run"), "{error}");
    assert_eq!(
        dial.dials.load(Ordering::SeqCst),
        1,
        "no new session for the patch"
    );
    assert_eq!(*locked(&dial.calls), ["fs.patch"]);
    // The next call dials a new session.
    assert_eq!(total(read_call(&pool, "attempt-1").unwrap()), 1);
    drop(pool);
    dial.join_guests();
}

#[test]
fn a_stop_or_a_new_boot_closes_the_session() {
    let dial = FakeDial::new(V2);
    let (pool, _) = pool_of(Box::new(Arc::clone(&dial)));
    assert_eq!(total(read_call(&pool, "attempt-1").unwrap()), 0);
    assert_eq!(pool.live(), 1);
    // A new boot drops the old session and closes its connection.
    assert_eq!(total(read_call(&pool, "attempt-2").unwrap()), 1);
    let first = locked(&dial.guests).remove(0);
    first.join().unwrap();
    // A stop drops the machine's session; its guest sees the connection end.
    pool.evict(&key("attempt-2").machine_id);
    assert_eq!(pool.live(), 0);
    dial.join_guests();
    assert_eq!(dial.dials.load(Ordering::SeqCst), 2);
}

/// A fake `sw-machined` that accepts one guest-control stream and serves a v2 session over
/// its chunked body, or answers 409 `launch_changed` when `expected_attempt_id` does not match.
fn machined(
    listener: UnixListener,
    calls: Arc<Mutex<Vec<String>>>,
    current_attempt: &'static str,
) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let (conn, _) = listener.accept().unwrap();
        let mut head = BufReader::new(conn.try_clone().unwrap());
        let mut request_line = String::new();
        head.read_line(&mut request_line).unwrap();
        loop {
            let mut line = String::new();
            head.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
        }
        let mut out = conn.try_clone().unwrap();
        let target = request_line.split_whitespace().nth(1).unwrap_or("");
        if let Some((_, query)) = target.split_once('?')
            && let Some(expected) = query.strip_prefix("expected_attempt_id=")
            && expected != current_attempt
        {
            let body = r#"{"code":"launch_changed","message":"launch moved"}"#;
            write!(
                out,
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nX-Sw-Runtime-Protocol: 1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            return request_line;
        }
        write!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.somewhere.guest-control\r\nX-Sw-Runtime-Protocol: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .unwrap();
        serve(
            ChunkedReader::new(head),
            ChunkedWriter::new(conn),
            V2,
            7,
            &calls,
        );
        request_line
    })
}

#[test]
fn a_session_runs_over_the_runtimes_chunked_guest_stream_with_attempt_binding() {
    let dir = std::env::temp_dir().join(format!("fc-pool-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("api.sock");
    let calls = Arc::default();
    let server = machined(
        UnixListener::bind(&socket).unwrap(),
        Arc::clone(&calls),
        "attempt-1",
    );
    let (pool, _) = pool_of(Box::new(RuntimeDial { socket }));
    assert_eq!(total(read_call(&pool, "attempt-1").unwrap()), 7);
    assert_eq!(
        total(read_call(&pool, "attempt-1").unwrap()),
        7,
        "the same stream"
    );
    pool.evict(&key("attempt-1").machine_id);
    let request_line = server.join().unwrap();
    assert!(
        request_line.starts_with(
            "POST /v1/machines/face0000000000000000000000000078/guest-control?expected_attempt_id=attempt-1 HTTP/1.1"
        ),
        "{request_line}"
    );
    assert_eq!(*locked(&calls), ["fs.read", "fs.read"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn launch_changed_from_runtime_surfaces_error_and_never_falls_back() {
    let dir = std::env::temp_dir().join(format!("fc-pool-launch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("api.sock");
    let calls = Arc::default();
    let server = machined(
        UnixListener::bind(&socket).unwrap(),
        Arc::clone(&calls),
        "attempt-2",
    );
    let (pool, _) = pool_of(Box::new(RuntimeDial { socket }));
    let err = read_call(&pool, "attempt-1").unwrap_err();
    assert_eq!(err.reason(), reason::SW_PROVIDER_TARGET_CHANGED);
    assert!(err.to_string().contains("launch changed"), "{err}");
    assert_eq!(pool.live(), 0);
    assert!(locked(&calls).is_empty());
    let _ = server.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn idle_timer_is_measured_from_last_call_release() {
    assert_eq!(IDLE, SignedDuration::from_secs(180));
    let dial = FakeDial::new(V2);
    let (pool, clock) = pool_of(Box::new(Arc::clone(&dial)));
    assert_eq!(total(read_call(&pool, "attempt-1").unwrap()), 0);
    clock.advance(IDLE - SignedDuration::from_secs(1));
    assert_eq!(pool.reap(), 1, "not idle long enough");
    let Lease::V2(held) = pool
        .lease(&key("attempt-1"), "dev", Duration::from_secs(5))
        .unwrap()
    else {
        panic!("no session");
    };
    // Call lasts longer than IDLE; while held it stays open.
    clock.advance(IDLE + SignedDuration::from_secs(5));
    assert_eq!(pool.reap(), 1, "a call holds it");
    // Releasing the call resets the idle window to now.
    drop(held);
    assert_eq!(pool.reap(), 1, "kept right after call release");
    clock.advance(IDLE - SignedDuration::from_secs(1));
    assert_eq!(pool.reap(), 1, "still within idle window after release");
    clock.advance(SignedDuration::from_secs(1));
    assert_eq!(pool.reap(), 0, "closed once IDLE elapsed after release");
    assert_eq!(pool.live(), 0);
    // Its guest saw the connection end, and the next call dials again.
    dial.join_guests();
    assert_eq!(total(read_call(&pool, "attempt-1").unwrap()), 1);
    drop(pool);
    dial.join_guests();
}

#[test]
fn pool_idle_timeout_can_be_overridden_in_tests() {
    let dial = FakeDial::new(V2);
    let clock = Arc::new(sw_compute::ManualClock::new(
        "2026-11-26T09:00:00Z".parse().unwrap(),
    ));
    let pool = Arc::new(
        MuxPool::new(Box::new(Arc::clone(&dial)), clock.clone())
            .with_idle(SignedDuration::from_secs(10)),
    );
    assert_eq!(total(read_call(&pool, "attempt-1").unwrap()), 0);
    clock.advance(SignedDuration::from_secs(9));
    assert_eq!(pool.reap(), 1);
    clock.advance(SignedDuration::from_secs(1));
    assert_eq!(pool.reap(), 0);
    dial.join_guests();
}

/// A dialer that blocks on a gate, counts invocations, records timeouts, and returns a fixed
/// non-v1 failure once released.
struct GatedFailingDial {
    dials: AtomicUsize,
    entered: Barrier,
    release: (Mutex<bool>, Condvar),
    timeouts: Mutex<Vec<Duration>>,
    error: PoolError,
}

impl Dial for Arc<GatedFailingDial> {
    fn dial(&self, _key: &BootKey, _user: &str, timeout: Duration) -> Result<MuxClient, DialError> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        locked(&self.timeouts).push(timeout);
        self.entered.wait();
        let (flag, cv) = &self.release;
        let mut ready = locked(flag);
        while !*ready {
            ready = cv.wait(ready).unwrap();
        }
        Err(DialError::Pool(self.error.clone()))
    }
}

#[test]
fn transient_dial_failure_is_shared_across_waiters_and_never_falls_back() {
    let dial = Arc::new(GatedFailingDial {
        dials: AtomicUsize::new(0),
        entered: Barrier::new(2),
        release: (Mutex::new(false), Condvar::new()),
        timeouts: Mutex::default(),
        error: PoolError::Transport("handshake EOF".into()),
    });
    let (pool, _) = pool_of(Box::new(Arc::clone(&dial)));
    let p1 = Arc::clone(&pool);
    let t1 = std::thread::spawn(move || read_call(&p1, "attempt-1"));
    // Wait until t1 is inside `dial`.
    dial.entered.wait();
    // Spawn three concurrent waiters that attach to t1's in-flight dial.
    let waiters: Vec<_> = (0..3)
        .map(|_| {
            let p = Arc::clone(&pool);
            std::thread::spawn(move || read_call(&p, "attempt-1"))
        })
        .collect();
    pool.wait_for_dial_waiters(&key("attempt-1").machine_id, 3);
    // A caller with a tiny deadline times out waiting without starting a new dial.
    let short = exchange(
        &pool,
        &target("attempt-1"),
        &ReadRequest::default(),
        Duration::from_millis(20),
        true,
    )
    .unwrap_err();
    assert_eq!(short.reason(), reason::SW_PROVIDER_TIMEOUT);
    // Release the failing dial: t1 and all 3 waiters share the single failure, never falling back.
    *locked(&dial.release.0) = true;
    dial.release.1.notify_all();
    for res in
        std::iter::once(t1.join().unwrap()).chain(waiters.into_iter().map(|h| h.join().unwrap()))
    {
        let err = res.unwrap_err();
        assert_eq!(err.reason(), reason::SW_PROVIDER_READ_FAILED);
        assert!(err.to_string().contains("handshake EOF"), "{err}");
    }
    assert_eq!(
        dial.dials.load(Ordering::SeqCst),
        1,
        "waiters shared the failing handshake instead of dialling serially"
    );
    assert_eq!(*locked(&dial.timeouts), [HANDSHAKE_TIMEOUT]);
}

#[test]
fn teardown_barrier_evicts_and_blocks_concurrent_sessions() {
    let dial = FakeDial::new(V2);
    let (pool, _) = pool_of(Box::new(Arc::clone(&dial)));
    assert_eq!(total(read_call(&pool, "attempt-1").unwrap()), 0);
    assert_eq!(pool.live(), 1);
    let guard = pool.begin_teardown(&key("attempt-1").machine_id);
    assert_eq!(pool.live(), 0, "teardown immediately evicts live session");
    dial.join_guests();
    let err = read_call(&pool, "attempt-1").unwrap_err();
    assert_eq!(err.reason(), reason::SW_PROVIDER_FAILED);
    assert!(err.to_string().contains("stopping"), "{err}");
    assert_eq!(
        dial.dials.load(Ordering::SeqCst),
        1,
        "no dial occurred during teardown"
    );
    drop(guard);
    // After teardown ends, a fresh launch can dial again.
    assert_eq!(total(read_call(&pool, "attempt-2").unwrap()), 1);
    drop(pool);
    dial.join_guests();
}

#[test]
fn try_lease_warm_reuses_live_session_and_respects_teardown_and_v1() {
    let dial = FakeDial::new(V2);
    let (pool, _) = pool_of(Box::new(Arc::clone(&dial)));
    let id = key("attempt-1").machine_id;
    assert!(
        pool.try_lease_warm(&id).unwrap().is_none(),
        "empty slot returns None"
    );

    // Dial once through exchange, then reuse via try_lease_warm with zero extra dials.
    assert_eq!(total(read_call(&pool, "attempt-1").unwrap()), 0);
    assert_eq!(dial.dials.load(Ordering::SeqCst), 1);
    let lease = pool
        .try_lease_warm(&id)
        .unwrap()
        .expect("live v2 session is returned without dialling");
    let reply = lease
        .client()
        .invoke(&ReadRequest::default(), Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(reply.total_bytes, 0);
    assert_eq!(dial.dials.load(Ordering::SeqCst), 1);
    drop(lease);

    // Teardown barrier refuses try_lease_warm immediately.
    let guard = pool.begin_teardown(&id);
    assert!(matches!(
        pool.try_lease_warm(&id),
        Err(PoolError::Stopping(_))
    ));
    drop(guard);
    assert!(pool.try_lease_warm(&id).unwrap().is_none());
    drop(pool);
    dial.join_guests();

    // V1Only slot never claims to be warm.
    let v1_dial = FakeDial::new(Behaviour {
        v1: true,
        hang_up_on: None,
    });
    let (v1_pool, _) = pool_of(Box::new(Arc::clone(&v1_dial)));
    assert!(matches!(
        read_call(&v1_pool, "attempt-1").unwrap(),
        Outcome::Fallback
    ));
    assert!(v1_pool.try_lease_warm(&id).unwrap().is_none());
    v1_dial.join_guests();
}
