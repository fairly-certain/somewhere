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
use sw_guest_protocol::v2::{self, Assembler, CALL, CANCEL, FAILURE, Failure, RESULT};

/// The methods relayed to a worker.
const WORKER_METHODS: &[&str] = &[
    "fs.read",
    "fs.patch",
    "fs.search",
    "fs.stat",
    "fs.list",
    "exec.warm",
];
/// Calls one session may have in flight.
const MAX_INFLIGHT: usize = 256;
/// Reply bytes queued for one session before it is closed as too slow: one whole largest
/// message and change.
pub(crate) const MAX_QUEUED: usize = v2::MAX_MESSAGE + (8 << 20);
/// How long one frame may take to reach a session's client.
const WRITE_DEADLINE: Duration = Duration::from_secs(30);

/// The `READY` capabilities of a v2 session.
pub(crate) fn capabilities(protected: bool) -> Vec<&'static str> {
    let mut all = v2::CAPABILITIES.to_vec();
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

struct V2 {
    session: Arc<Session>,
    user: String,
    ping: Vec<u8>,
    inflight: Mutex<HashMap<u32, (Arc<Worker>, u32)>>,
    outbox: Outbox,
}

impl Sink for V2 {
    fn frame(&self, stream: u32, kind: u8, data: &[u8], last: bool) {
        if last {
            // The stream is free again before its last frame can reach the client.
            self.inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&stream);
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

    fn inflight(&self) -> std::sync::MutexGuard<'_, HashMap<u32, (Arc<Worker>, u32)>> {
        self.inflight.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One call. `Err` is a protocol error that ends the session: the stream is in use.
    fn call(self: &Arc<Self>, stream: u32, message: &[u8]) -> Result<(), ()> {
        let mut inflight = self.inflight();
        if inflight.contains_key(&stream) {
            return Err(());
        }
        let call = match v2::decode_call(message) {
            Ok(call) => call,
            Err(e) => {
                drop(inflight);
                self.fail(stream, &Failure::new("invalid_call", e.0));
                return Ok(());
            }
        };
        let refused = if call.method == "ping" {
            drop(inflight);
            self.reply(stream, RESULT, &self.ping);
            return Ok(());
        } else if !WORKER_METHODS.contains(&call.method.as_str()) {
            let message = format!("method {:?} is not served", call.method);
            Failure::new("unknown_method", message)
        } else if !call.user.is_empty() && call.user != self.user {
            let message = format!("this session runs calls as {:?} only", self.user);
            Failure::new("user_mismatch", message)
        } else if inflight.len() >= MAX_INFLIGHT {
            Failure::new("busy", "the session has too many calls in flight")
        } else {
            // The lock is held until the route is recorded, so its reply cannot finish first.
            let sink: Arc<dyn Sink> = Arc::clone(self) as Arc<dyn Sink>;
            match workers::for_user(&self.user)
                .and_then(|worker| Ok((worker.call(sink, stream, message)?, worker)))
            {
                Ok((ours, worker)) => {
                    inflight.insert(stream, (worker, ours));
                    return Ok(());
                }
                Err(failure) => failure,
            }
        };
        drop(inflight);
        self.fail(stream, &refused);
        Ok(())
    }

    fn cancel(&self, stream: u32) {
        let found = self.inflight().get(&stream).cloned();
        if let Some((worker, ours)) = found {
            worker.cancel(ours);
        }
    }

    /// Detaches every call in flight from its worker and cancels it there.
    fn abandon(&self) {
        let calls: Vec<(Arc<Worker>, u32)> = self.inflight().drain().map(|(_, c)| c).collect();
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
        inflight: Mutex::new(HashMap::new()),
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
                Ok(Some((stream, CALL, data))) => state.call(stream, &data).is_err(),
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
}
