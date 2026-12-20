//! A protocol v2 session in the root agent: after `READY`, reads multiplexed frames, answers
//! `ping` itself, and relays every workspace call to the session user's worker
//! ([`crate::workers`]), whose replies come back on the same stream. Calls run concurrently.
//!
//! A session is bound to the user it opened with: a call may name no other. Every reply goes
//! through the session's own bounded queue and writer thread, which writes under a deadline, so
//! a client that stops reading is closed without holding up the worker relay that other
//! sessions of the user share. A call on a stream that already has one in flight is a protocol
//! error that ends the session. When the session ends, its calls are detached from the worker
//! and cancelled there.

use crate::session::Session;
use crate::workers::{self, Sink, Worker};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use sw_guest_protocol::jsonw::ObjectWriter;
use sw_guest_protocol::v2::{self, Assembler, CALL, CALL_BIN, CANCEL, FAILURE, Failure, RESULT};

/// The methods relayed to a worker — derived from the single `sw-guest-protocol` registry
/// so advertised and relayed capabilities can never drift.
const WORKER_METHODS: &[&str] = v2::WORKER_CAPABILITIES;
/// Calls one session may have in flight.
const MAX_INFLIGHT: usize = 256;
/// Reply bytes queued for one session before it is closed as too slow: one whole largest
/// message and change.
pub(crate) const MAX_QUEUED: usize = v2::MAX_MESSAGE + (8 << 20);
/// How long one frame may take to reach a session's client.
const WRITE_DEADLINE: Duration = Duration::from_secs(30);

/// The `READY` capabilities of a v2 session, derived from `v2::CAPABILITIES` (callable methods
/// plus framing capabilities like `fs.binary.v1`), while `WORKER_METHODS` stays strictly limited
/// to callable worker methods.
pub(crate) fn capabilities(protected: bool) -> Vec<&'static str> {
    let mut all = Vec::with_capacity(v2::CAPABILITIES.len() + usize::from(protected));
    all.extend_from_slice(v2::CAPABILITIES);
    if protected {
        all.push(crate::session::NO_CORE_CAPABILITY);
    }
    all
}

/// A session's outgoing frames, written by its own thread.
#[derive(Default)]
struct Outbox {
    state: Mutex<Queued>,
    ready: Condvar,
}

#[derive(Default)]
struct Queued {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    closed: bool,
}

impl Outbox {
    fn queued(&self) -> std::sync::MutexGuard<'_, Queued> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues a frame without waiting; false when the queue is closed or would overflow.
    fn push(&self, frame: Vec<u8>) -> bool {
        let mut queued = self.queued();
        if queued.closed || queued.bytes + frame.len() > MAX_QUEUED {
            return false;
        }
        queued.bytes += frame.len();
        queued.frames.push_back(frame);
        self.ready.notify_one();
        true
    }

    /// The next frame, waiting for one; `None` once the queue is closed.
    fn pop(&self) -> Option<Vec<u8>> {
        let mut queued = self.queued();
        loop {
            if queued.closed {
                return None;
            }
            if let Some(frame) = queued.frames.pop_front() {
                queued.bytes -= frame.len();
                return Some(frame);
            }
            queued = self.ready.wait(queued).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn close(&self) {
        let mut queued = self.queued();
        queued.closed = true;
        queued.frames.clear();
        queued.bytes = 0;
        self.ready.notify_all();
    }
}

#[derive(Clone)]
enum InflightEntry {
    /// Reserved while relaying to the worker without holding `self.inflight`.
    Pending { cancel_requested: bool },
    /// Active call routed to `worker` under worker stream `ours`.
    Active { worker: Arc<Worker>, ours: u32 },
}

#[derive(Default)]
struct Inflight {
    entries: HashMap<u32, InflightEntry>,
    abandoned: bool,
}

struct V2 {
    session: Arc<Session>,
    user: String,
    ping: Vec<u8>,
    inflight: Mutex<Inflight>,
    outbox: Outbox,
}

impl Sink for V2 {
    fn frame(&self, stream: u32, kind: u8, data: &[u8], last: bool) {
        if last {
            // The stream is free again before its last frame can reach the client.
            self.inflight().entries.remove(&stream);
        }
        if let Ok(wire) = v2::encode_frame(stream, kind, data) {
            self.queue(wire);
        }
    }
}

impl V2 {
    /// Queues one frame. A client too slow to take its replies is closed, never waited for.
    fn queue(&self, wire: Vec<u8>) {
        if !self.outbox.push(wire) {
            self.close();
        }
    }

    fn close(&self) {
        self.outbox.close();
        self.session.conn().shutdown();
    }

    /// Writes queued frames until the queue closes or the client stops taking them in time.
    fn write(&self) {
        while let Some(frame) = self.outbox.pop() {
            if self
                .session
                .conn()
                .send_within(&frame, WRITE_DEADLINE)
                .is_err()
            {
                break;
            }
        }
        self.close();
    }

    fn reply(&self, stream: u32, kind: u8, data: &[u8]) {
        let _ = v2::for_each_frame(stream, kind, data, |wire| {
            self.queue(wire.to_vec());
            Ok(())
        });
    }

    fn fail(&self, stream: u32, failure: &Failure) {
        self.reply(stream, FAILURE, &failure.encode());
    }

    fn inflight(&self) -> std::sync::MutexGuard<'_, Inflight> {
        self.inflight.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One call. `Err` is a protocol error that ends the session: the stream is in use.
    fn call(self: &Arc<Self>, stream: u32, kind: u8, message: &[u8]) -> Result<(), ()> {
        self.call_routed(stream, kind, message, |sink| {
            workers::for_user(&self.user)
                .and_then(|worker| Ok((worker.call(sink, stream, kind, message)?, worker)))
        })
    }

    fn call_routed(
        self: &Arc<Self>,
        stream: u32,
        kind: u8,
        message: &[u8],
        route: impl FnOnce(Arc<dyn Sink>) -> Result<(u32, Arc<Worker>), Failure>,
    ) -> Result<(), ()> {
        let mut inflight = self.inflight();
        if inflight.abandoned || inflight.entries.contains_key(&stream) {
            return Err(());
        }
        let peeked = if kind == CALL_BIN {
            v2::peek_binary_call_method_and_user(message)
        } else {
            v2::peek_call_method_and_user(message)
        };
        let (method, user) = match peeked {
            Ok(pair) => pair,
            Err(e) => {
                drop(inflight);
                self.fail(stream, &Failure::new("invalid_call", e.0));
                return Ok(());
            }
        };
        if method == "ping" {
            drop(inflight);
            if kind == CALL_BIN {
                self.fail(
                    stream,
                    &Failure::new("invalid_call", "ping does not accept binary framing"),
                );
                return Ok(());
            }
            match v2::decode_call(message) {
                Ok(call) if !call.user.is_empty() && call.user != self.user => {
                    self.fail(
                        stream,
                        &Failure::new(
                            "user_mismatch",
                            format!("this session runs calls as {:?} only", self.user),
                        ),
                    );
                }
                Ok(_) => self.reply(stream, RESULT, &self.ping),
                Err(e) => self.fail(stream, &Failure::new("invalid_call", e.0)),
            }
            return Ok(());
        }
        let refused = if !WORKER_METHODS.contains(&method.as_str()) {
            let message = format!("method {method:?} is not served");
            Some(Failure::new("unknown_method", message))
        } else if !user.is_empty() && user != self.user {
            let message = format!("this session runs calls as {:?} only", self.user);
            Some(Failure::new("user_mismatch", message))
        } else if inflight.entries.len() >= MAX_INFLIGHT {
            Some(Failure::new(
                "busy",
                "the session has too many calls in flight",
            ))
        } else {
            None
        };
        if let Some(failure) = refused {
            drop(inflight);
            self.fail(stream, &failure);
            return Ok(());
        }
        // Reserve the stream slot and release `self.inflight` before calling into `workers` or
        // writing to the worker socket, so `Worker::relay` -> `V2::frame` can never block on
        // `self.inflight` while `V2::call` blocks on socket I/O.
        inflight.entries.insert(
            stream,
            InflightEntry::Pending {
                cancel_requested: false,
            },
        );
        drop(inflight);

        let sink: Arc<dyn Sink> = Arc::clone(self) as Arc<dyn Sink>;
        match route(sink) {
            Ok((ours, worker)) => {
                let mut inflight = self.inflight();
                if inflight.abandoned {
                    inflight.entries.remove(&stream);
                    drop(inflight);
                    worker.detach(ours);
                    worker.cancel(ours);
                } else if let Some(entry) = inflight.entries.get_mut(&stream) {
                    let cancel_requested = matches!(
                        entry,
                        InflightEntry::Pending {
                            cancel_requested: true
                        }
                    );
                    *entry = InflightEntry::Active {
                        worker: Arc::clone(&worker),
                        ours,
                    };
                    drop(inflight);
                    if cancel_requested {
                        worker.cancel(ours);
                    }
                }
                // Otherwise `V2::frame(..., last = true)` already completed and removed the slot.
                Ok(())
            }
            Err(failure) => {
                self.inflight().entries.remove(&stream);
                self.fail(stream, &failure);
                Ok(())
            }
        }
    }

    fn cancel(&self, stream: u32) {
        let active = {
            let mut inflight = self.inflight();
            match inflight.entries.get_mut(&stream) {
                Some(InflightEntry::Active { worker, ours }) => Some((Arc::clone(worker), *ours)),
                Some(InflightEntry::Pending { cancel_requested }) => {
                    *cancel_requested = true;
                    None
                }
                None => None,
            }
        };
        if let Some((worker, ours)) = active {
            worker.cancel(ours);
        }
    }

    /// Detaches every call in flight from its worker and cancels it there.
    fn abandon(&self) {
        let calls: Vec<(Arc<Worker>, u32)> = {
            let mut inflight = self.inflight();
            inflight.abandoned = true;
            inflight
                .entries
                .drain()
                .filter_map(|(_, entry)| match entry {
                    InflightEntry::Active { worker, ours } => Some((worker, ours)),
                    InflightEntry::Pending { .. } => None,
                })
                .collect()
        };
        for (worker, ours) in calls {
            worker.detach(ours);
            worker.cancel(ours);
        }
    }
}

// Shutdown must wake the writer even if the session reader unwinds.
struct SessionCleanup<'a>(&'a V2);

impl Drop for SessionCleanup<'_> {
    fn drop(&mut self) {
        self.0.close();
        self.0.abandon();
    }
}

/// Serves one v2 session for `user` until the connection ends or breaks the protocol.
pub(crate) fn serve(session: &Arc<Session>, user: &str, version: &str, boot: &[u8]) {
    let ping = ObjectWriter::new()
        .i64("protocol", sw_guest_protocol::PROTOCOL_VERSION_V2)
        .str("version", version)
        .str("boot_id", &String::from_utf8_lossy(boot))
        .finish();
    let state = Arc::new(V2 {
        session: Arc::clone(session),
        user: user.to_owned(),
        ping,
        inflight: Mutex::new(Inflight::default()),
        outbox: Outbox::default(),
    });
    std::thread::scope(|scope| {
        let Ok(writer) = std::thread::Builder::new().spawn_scoped(scope, || state.write()) else {
            return;
        };
        let cleanup = SessionCleanup(&state);
        let mut assembler = Assembler::new();
        loop {
            let message = session
                .conn()
                .read_v2_frame()
                .and_then(|(header, data)| assembler.push(header, data));
            let ended = match message {
                Ok(Some((stream, kind @ (CALL | CALL_BIN), data))) => {
                    state.call(stream, kind, &data).is_err()
                }
                Ok(Some((stream, CANCEL, _))) => {
                    state.cancel(stream);
                    false
                }
                Ok(Some(_)) | Ok(None) => false,
                Err(_) => true,
            };
            if ended {
                break;
            }
        }
        drop(cleanup);
        let _ = writer.join();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    fn test_v2() -> (Arc<V2>, UnixStream) {
        let (server, client) = UnixStream::pair().unwrap();
        let session = Session::new(OwnedFd::from(server));
        let state = Arc::new(V2 {
            session,
            user: "tester".into(),
            ping: b"{}".to_vec(),
            inflight: Mutex::new(Inflight::default()),
            outbox: Outbox::default(),
        });
        (state, client)
    }

    #[test]
    fn the_outbox_refuses_past_its_bound_and_after_close() {
        let outbox = Outbox::default();
        assert!(outbox.push(vec![0; MAX_QUEUED - 1]));
        assert!(
            !outbox.push(vec![0; 2]),
            "a full queue refuses instead of waiting"
        );
        assert_eq!(outbox.pop().map(|f| f.len()), Some(MAX_QUEUED - 1));
        assert!(outbox.push(vec![1]));
        outbox.close();
        assert!(!outbox.push(vec![1]));
        assert_eq!(outbox.pop(), None);
    }

    #[test]
    fn call_drops_inflight_lock_before_routing_so_relay_frame_never_deadlocks() {
        let (state, _client) = test_v2();
        let (w_ours, _w_theirs) = UnixStream::pair().unwrap();
        let worker = Worker::for_test(w_ours);
        let msg = v2::encode_call("fs.stat", "tester", b"{}");

        // While `call_routed` is inside the relay step, `self.inflight` MUST NOT be held:
        // delivering a final frame on the same stream must succeed immediately and clear the slot
        // without deadlocking or leaking the stream ID.
        state
            .call_routed(7, CALL, &msg, |sink| {
                // Re-entering `V2::frame` while routing would deadlock if `inflight` were held.
                sink.frame(7, RESULT, b"{}", true);
                Ok((42, Arc::clone(&worker)))
            })
            .unwrap();
        assert!(
            !state.inflight().entries.contains_key(&7),
            "completed stream must not be re-inserted as active"
        );

        // Because stream 7 was cleanly freed, reusing stream 7 succeeds.
        state
            .call_routed(7, CALL, &msg, |_| Ok((43, Arc::clone(&worker))))
            .unwrap();
        assert!(matches!(
            state.inflight().entries.get(&7),
            Some(InflightEntry::Active { ours: 43, .. })
        ));
    }

    #[test]
    fn pending_cancel_and_abandon_propagate_once_worker_call_returns() {
        // 1. Cancel arriving while Pending sends CANCEL to the worker once routing returns.
        let (state, _client) = test_v2();
        let (w_ours, mut w_theirs) = UnixStream::pair().unwrap();
        w_theirs
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let worker = Worker::for_test(w_ours);
        let msg = v2::encode_call("fs.read", "tester", b"{}");

        state
            .call_routed(3, CALL, &msg, |_| {
                state.cancel(3);
                Ok((99, Arc::clone(&worker)))
            })
            .unwrap();
        let (header, _) = v2::read_frame(&mut w_theirs).unwrap();
        assert_eq!((header.stream, header.kind), (99, CANCEL));

        // 2. Abandon arriving while Pending detaches and cancels once routing returns.
        let (state2, _client2) = test_v2();
        let (w2_ours, mut w2_theirs) = UnixStream::pair().unwrap();
        w2_theirs
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let worker2 = Worker::for_test(w2_ours);

        state2
            .call_routed(5, CALL, &msg, |_| {
                state2.abandon();
                Ok((101, Arc::clone(&worker2)))
            })
            .unwrap();
        assert!(state2.inflight().entries.is_empty());
        let (header, _) = v2::read_frame(&mut w2_theirs).unwrap();
        assert_eq!((header.stream, header.kind), (101, CANCEL));

        // 3. Routing error clears the Pending reservation cleanly.
        let (state3, _client3) = test_v2();
        state3
            .call_routed(8, CALL, &msg, |_| {
                Err(Failure::new("worker_unavailable", "down"))
            })
            .unwrap();
        assert!(!state3.inflight().entries.contains_key(&8));
    }

    #[test]
    fn ping_fully_validates_envelope_and_user() {
        let (state, _client) = test_v2();
        let drain_reply = || {
            let wire = state.outbox.pop().expect("reply frame");
            let header = v2::decode_header(wire[..v2::HEADER_LEN].try_into().unwrap()).unwrap();
            (header.kind, wire[v2::HEADER_LEN..].to_vec())
        };

        // Valid ping succeeds.
        state
            .call_routed(1, CALL, br#"{"method":"ping","params":{}}"#, |_| {
                panic!("ping must not route to worker")
            })
            .unwrap();
        assert_eq!(drain_reply().0, RESULT);

        // Trailing duplicate null clears user, so ping succeeds for session user.
        state
            .call_routed(
                2,
                CALL,
                br#"{"method":"ping","user":"other","user":null}"#,
                |_| panic!("ping must not route to worker"),
            )
            .unwrap();
        assert_eq!(drain_reply().0, RESULT);

        // Mismatched user on ping is refused.
        state
            .call_routed(3, CALL, br#"{"method":"ping","user":"other"}"#, |_| {
                panic!("ping must not route to worker")
            })
            .unwrap();
        let (kind, body) = drain_reply();
        assert_eq!(kind, FAILURE);
        assert_eq!(Failure::decode(&body).code, "user_mismatch");

        // Malformed nested params on ping are refused as invalid_call.
        state
            .call_routed(4, CALL, br#"{"method":"ping","params":{"bad":}}"#, |_| {
                panic!("ping must not route to worker")
            })
            .unwrap();
        let (kind, body) = drain_reply();
        assert_eq!(kind, FAILURE);
        assert_eq!(Failure::decode(&body).code, "invalid_call");

        // Wrong-case field name is refused as invalid_call.
        state
            .call_routed(5, CALL, br#"{"Method":"ping"}"#, |_| {
                panic!("ping must not route to worker")
            })
            .unwrap();
        let (kind, body) = drain_reply();
        assert_eq!(kind, FAILURE);
        assert_eq!(Failure::decode(&body).code, "invalid_call");
    }
}
