//! The workspace worker: `sw-guestd --worker`, started by the root agent for one guest
//! user with that user's identity already applied. It serves protocol v2 calls that the agent
//! relays over the socket on its stdin, each on its own thread (at most [`MAX_CONCURRENT`]
//! running at once). A call past [`MAX_ADMITTED`] calls or [`MAX_ADMITTED_BYTES`] bytes in the
//! worker is refused as `busy` before any thread starts for it. A call cancelled before it runs
//! is not run, and a reply too large for one message becomes a `reply_too_large` failure. The
//! worker ends when the agent closes the socket. It refuses to run as root.

use crate::exec_warm::{self, Cancel, Login};
use crate::{fs_cas, fs_meta, fs_patch, fs_read, fs_search, fs_transfer};
use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use sw_guest_protocol::jsonw::DecodeError;
use sw_guest_protocol::v2::{
    self, Assembler, CALL, CALL_BIN, CANCEL, FAILURE, Failure, MAX_MESSAGE, RESULT, RESULT_BIN,
};
use sw_guest_protocol::wire::{
    CasApplyReq, CasManifestReq, CasMissingReq, CasPutBinMeta, CasPutReq, ExecRequest, ListRequest,
    PatchRequest, Problem, ReadRequest, SearchRequest, StatRequest, TransferAbortReq,
    TransferCommitReq, TransferReadReq, TransferStageWriteBinMeta, TransferStageWriteReq,
    TransferStatReq, Wire,
};

pub(crate) const MAX_CONCURRENT: usize = 16;
/// Calls the worker holds at once, running or waiting for a slot.
pub(crate) const MAX_ADMITTED: usize = 64;
/// Bytes of call messages the worker holds at once.
pub(crate) const MAX_ADMITTED_BYTES: usize = 64 << 20;
/// Reply bytes queued for the agent before the worker closes as backed up: one whole largest
/// message and change.
pub(crate) const MAX_QUEUED: usize = MAX_MESSAGE + (8 << 20);
/// How long one frame write to the root agent may block before the worker closes.
const WRITE_DEADLINE: Duration = Duration::from_secs(30);

/// The worker's entry point; returns the process exit code.
pub(crate) fn run(bases: Vec<String>) -> i32 {
    let mut stderr = io::stderr();
    crate::path_guard::allow_bases(bases);
    if crate::fsys::euid() == 0 {
        let _ = stderr.write_all(b"the workspace worker never runs as root\n");
        return 2;
    }
    if crate::protect::protect().is_err() {
        let _ = stderr.write_all(b"the workspace worker could not disable process dumps\n");
        return 1;
    }
    let home = std::env::var("HOME").unwrap_or_default();
    if !home.starts_with('/') {
        let _ = stderr.write_all(b"the workspace worker needs an absolute HOME\n");
        return 2;
    }
    let login = Login::for_home(home, std::env::var("USER").unwrap_or_default());
    // The agent's end of the socket pair is on stdin; a close-on-exec duplicate keeps it out
    // of every command the worker starts.
    let socket = match io::stdin().as_fd().try_clone_to_owned() {
        Ok(fd) => UnixStream::from(fd),
        Err(_) => return 1,
    };
    serve(socket, login);
    0
}

/// Admission bounds on calls and bytes held by the worker at once.
#[derive(Debug, Default)]
struct Slots {
    state: Mutex<Counts>,
}

#[derive(Debug, Default)]
struct Counts {
    admitted: usize,
    bytes: usize,
}

impl Slots {
    fn counts(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Admits a call of `bytes`, or refuses it when the worker holds too much already.
    fn admit(&self, bytes: usize) -> bool {
        let mut counts = self.counts();
        if counts.admitted >= MAX_ADMITTED || counts.bytes + bytes > MAX_ADMITTED_BYTES {
            return false;
        }
        counts.admitted += 1;
        counts.bytes += bytes;
        true
    }

    fn release(&self, bytes: usize) {
        let mut counts = self.counts();
        counts.admitted -= 1;
        counts.bytes -= bytes;
    }
}

/// The worker's outgoing frames, written by its dedicated writer thread so socket backpressure
/// never blocks the reader thread.
#[derive(Default)]
struct Outbox {
    state: Mutex<Queued>,
    ready: Condvar,
    space: Condvar,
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
    fn try_push(&self, frame: Vec<u8>) -> bool {
        let mut queued = self.queued();
        if queued.closed || queued.bytes + frame.len() > MAX_QUEUED {
            return false;
        }
        queued.bytes += frame.len();
        queued.frames.push_back(frame);
        self.ready.notify_one();
        true
    }

    /// Queues a frame, waiting up to `deadline` for space if the outbox is temporarily full;
    /// false when the queue is closed or still full after `deadline`.
    fn push_within(&self, frame: Vec<u8>, deadline: Duration) -> bool {
        let mut queued = self.queued();
        if !queued.closed && queued.bytes + frame.len() > MAX_QUEUED {
            let (guard, _) = self
                .space
                .wait_timeout_while(queued, deadline, |q| {
                    !q.closed && q.bytes + frame.len() > MAX_QUEUED
                })
                .unwrap_or_else(|e| e.into_inner());
            queued = guard;
        }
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
                self.space.notify_all();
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
        self.space.notify_all();
    }
}

struct Job {
    stream: u32,
    kind: u8,
    data: Vec<u8>,
    cancel: Arc<Cancel>,
    bytes: usize,
}

/// Maximum time shutdown waits for worker threads to exit before detaching blocked ones.
const SHUTDOWN_JOIN_BUDGET: Duration = Duration::from_secs(3);

#[derive(Default)]
struct PoolState {
    jobs: VecDeque<Job>,
    active: usize,
    pending: usize,
    idle: usize,
    closed: bool,
    handles: Vec<std::thread::JoinHandle<()>>,
}

/// Fixed bounded worker thread pool spawned lazily up to [`MAX_CONCURRENT`].
#[derive(Default)]
struct WorkerPool {
    state: Mutex<PoolState>,
    ready: Condvar,
    exited: Condvar,
}

impl WorkerPool {
    fn close(&self) -> Vec<Job> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        self.ready.notify_all();
        st.jobs.drain(..).collect()
    }

    /// Closes the pool, waits up to `budget` for active workers to exit, joins all handles if
    /// they exited, or detaches still-blocked threads cleanly so shutdown never hangs. Returns
    /// the number of still-active workers detached at the deadline.
    fn drain_and_wait(&self, budget: Duration) -> (Vec<Job>, usize) {
        let (dropped_jobs, handles, still_active) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            let dropped = st.jobs.drain(..).collect();
            let handles = std::mem::take(&mut st.handles);
            self.ready.notify_all();
            let (guard, _) = self
                .exited
                .wait_timeout_while(st, budget, |s| s.active > 0)
                .unwrap_or_else(|e| e.into_inner());
            (dropped, handles, guard.active)
        };
        if still_active == 0 {
            for handle in handles {
                let _ = handle.join();
            }
        }
        (dropped_jobs, still_active)
    }

    fn enqueue(&self, shared: &Arc<Shared>, job: Job) -> Vec<Job> {
        let need_spawn = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return vec![job];
            }
            st.jobs.push_back(job);
            let spawn = st.jobs.len() > st.idle + st.pending && st.active < MAX_CONCURRENT;
            if spawn {
                st.active += 1;
                st.pending += 1;
            }
            self.ready.notify_one();
            spawn
        };
        if need_spawn {
            let worker_shared = Arc::clone(shared);
            #[expect(
                clippy::disallowed_methods,
                reason = "bounded lazy worker pool capped at MAX_CONCURRENT with bounded shutdown join"
            )]
            let spawned = std::thread::Builder::new().spawn(move || {
                worker_loop(&worker_shared);
            });
            match spawned {
                Ok(handle) => {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.handles.push(handle);
                }
                Err(_) => {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.pending = st.pending.saturating_sub(1);
                    st.active = st.active.saturating_sub(1);
                    if st.active == 0 {
                        self.exited.notify_all();
                        return st.jobs.drain(..).collect();
                    }
                }
            }
        }
        Vec::new()
    }

    #[cfg(test)]
    fn spawned_count(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active
    }
}

struct WorkerExitGuard<'a>(&'a WorkerPool);

impl Drop for WorkerExitGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active = st.active.saturating_sub(1);
        if st.active == 0 {
            self.0.exited.notify_all();
        }
    }
}

fn worker_loop(shared: &Arc<Shared>) {
    let _exit = WorkerExitGuard(&shared.pool);
    let mut was_pending = true;
    loop {
        let job = {
            let mut st = shared.pool.state.lock().unwrap_or_else(|e| e.into_inner());
            if was_pending {
                st.pending = st.pending.saturating_sub(1);
                was_pending = false;
            }
            st.idle += 1;
            loop {
                if st.closed {
                    st.idle -= 1;
                    break None;
                }
                if let Some(job) = st.jobs.pop_front() {
                    st.idle -= 1;
                    break Some(job);
                }
                st = shared
                    .pool
                    .ready
                    .wait(st)
                    .unwrap_or_else(|e| e.into_inner());
            }
        };
        let Some(job) = job else {
            break;
        };
        shared.answer(job.stream, job.kind, &job.data, &job.cancel);
        shared.slots.release(job.bytes);
    }
}

struct Shared {
    login: Login,
    socket: UnixStream,
    outbox: Outbox,
    calls: Mutex<HashMap<u32, Arc<Cancel>>>,
    calls_changed: Condvar,
    slots: Slots,
    pool: WorkerPool,
}

impl Shared {
    fn close(&self) {
        self.outbox.close();
        let _ = self.socket.shutdown(Shutdown::Both);
    }

    fn write_loop(&self, mut writer: UnixStream, deadline: Duration) {
        let _ = writer.set_write_timeout(Some(deadline));
        while let Some(frame) = self.outbox.pop() {
            if writer.write_all(&frame).is_err() {
                break;
            }
        }
        self.close();
    }

    fn queue_frames(&self, stream: u32, kind: u8, data: &[u8], blocking: bool) {
        let enqueue = |frame: &[u8]| {
            let ok = if blocking {
                self.outbox.push_within(frame.to_vec(), WRITE_DEADLINE)
            } else {
                self.outbox.try_push(frame.to_vec())
            };
            if ok {
                Ok(())
            } else {
                self.close();
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "outbox closed"))
            }
        };
        if data.len() > MAX_MESSAGE {
            let message = format!(
                "the reply is {} bytes, over the {MAX_MESSAGE}-byte message limit",
                data.len()
            );
            let failure = Failure::new("reply_too_large", message).encode();
            let _ = v2::for_each_frame(stream, FAILURE, &failure, enqueue);
            return;
        }
        let _ = v2::for_each_frame(stream, kind, data, enqueue);
    }

    /// Sends one message from a worker call thread. One too large for the wire is never dropped
    /// silently: the call gets a small `reply_too_large` failure instead, as nothing of it was
    /// written.
    fn send(&self, stream: u32, kind: u8, data: &[u8]) {
        self.queue_frames(stream, kind, data, true);
    }

    /// Sends one small failure message without ever blocking the reader thread.
    fn send_nonblocking(&self, stream: u32, kind: u8, data: &[u8]) {
        self.queue_frames(stream, kind, data, false);
    }

    fn forget(&self, stream: u32) {
        let mut calls = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        calls.remove(&stream);
        if calls.is_empty() {
            self.calls_changed.notify_all();
        }
    }

    fn cancel_all(&self) {
        let running: Vec<Arc<Cancel>> = self
            .calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for cancel in running {
            cancel.cancel();
        }
    }

    fn force_kill_all(&self) {
        let running: Vec<Arc<Cancel>> = self
            .calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for cancel in running {
            cancel.force_kill();
        }
    }

    /// Cancels every active call (`SIGTERM`), waits up to `grace` for steps to exit cleanly, and
    /// escalates stubborn step process groups to `SIGKILL` before waiting for reaping so shutting
    /// down the worker never leaves orphaned step processes behind.
    fn shutdown_calls(&self, grace: Duration) {
        self.cancel_all();
        let mut calls = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        if !calls.is_empty() {
            let (guard, _) = self
                .calls_changed
                .wait_timeout_while(calls, grace, |c| !c.is_empty())
                .unwrap_or_else(|e| e.into_inner());
            calls = guard;
        }
        if !calls.is_empty() {
            drop(calls);
            self.force_kill_all();
            let calls = self.calls.lock().unwrap_or_else(|e| e.into_inner());
            let _ = self
                .calls_changed
                .wait_timeout_while(calls, Duration::from_secs(3), |c| !c.is_empty())
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Runs one admitted call on its own thread's turn and replies.
    fn answer(&self, stream: u32, kind: u8, data: &[u8], cancel: &Cancel) {
        let reply = if cancel.cancelled() {
            Err(Problem::new(
                "cancelled",
                "the call was cancelled before it ran",
            ))
        } else {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                dispatch_with_kind(&self.login, kind, data, cancel)
            }))
            .unwrap_or_else(|_| Err(Problem::new("internal", "the worker failed this call")))
        };
        self.forget(stream);
        match reply {
            Ok((reply_kind, result)) => self.send(stream, reply_kind, &result),
            Err(problem) => self.send(
                stream,
                FAILURE,
                &Failure::new(&problem.code, problem.message).encode(),
            ),
        }
    }
}

/// Ensures the writer thread wakes and running calls are cancelled and escalated (`SIGTERM` ->
/// `SIGKILL`) before the worker exits, even if the reader unwinds.
struct WorkerCleanup<'a>(&'a Shared, Duration);

impl Drop for WorkerCleanup<'_> {
    fn drop(&mut self) {
        self.0.close();
        for dropped in self.0.pool.close() {
            self.0.forget(dropped.stream);
            self.0.slots.release(dropped.bytes);
        }
        self.0.shutdown_calls(self.1);
        let (dropped, _) = self.0.pool.drain_and_wait(SHUTDOWN_JOIN_BUDGET);
        for job in dropped {
            self.0.forget(job.stream);
            self.0.slots.release(job.bytes);
        }
    }
}

/// Serves calls from `socket` until it closes, then cancels the calls still running.
pub(crate) fn serve(socket: UnixStream, login: Login) {
    serve_with_deadline(socket, login, WRITE_DEADLINE);
}

fn serve_with_deadline(socket: UnixStream, login: Login, write_deadline: Duration) {
    serve_with_options(socket, login, write_deadline, exec_warm::TERM_GRACE);
}

fn serve_with_options(
    socket: UnixStream,
    login: Login,
    write_deadline: Duration,
    term_grace: Duration,
) {
    let Ok(writer) = socket.try_clone() else {
        return;
    };
    let Ok(closer) = socket.try_clone() else {
        return;
    };
    let shared = Arc::new(Shared {
        login,
        socket: closer,
        outbox: Outbox::default(),
        calls: Mutex::new(HashMap::new()),
        calls_changed: Condvar::new(),
        slots: Slots::default(),
        pool: WorkerPool::default(),
    });
    let mut reader = socket;
    std::thread::scope(|scope| {
        let writer_shared = Arc::clone(&shared);
        let Ok(writer_handle) = std::thread::Builder::new().spawn_scoped(scope, move || {
            writer_shared.write_loop(writer, write_deadline)
        }) else {
            return;
        };
        let cleanup = WorkerCleanup(&shared, term_grace);
        let mut assembler = Assembler::new();
        loop {
            let message = v2::read_frame(&mut reader).and_then(|(h, d)| assembler.push(h, d));
            let (stream, kind, data) = match message {
                Ok(Some(message)) => message,
                Ok(None) => continue,
                Err(_) => break,
            };
            match kind {
                CALL | CALL_BIN => start(&shared, stream, kind, data),
                CANCEL => {
                    let call = shared
                        .calls
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&stream)
                        .cloned();
                    if let Some(cancel) = call {
                        cancel.cancel();
                    }
                }
                _ => {}
            }
        }
        drop(cleanup);
        let _ = writer_handle.join();
    });
}

fn start(shared: &Arc<Shared>, stream: u32, kind: u8, data: Vec<u8>) {
    let bytes = data.len();
    if !shared.slots.admit(bytes) {
        let busy = Failure::new("busy", "the worker holds too many calls; retry later");
        return shared.send_nonblocking(stream, FAILURE, &busy.encode());
    }
    let cancel = Arc::new(Cancel::default());
    shared
        .calls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(stream, Arc::clone(&cancel));
    let job = Job {
        stream,
        kind,
        data,
        cancel,
        bytes,
    };
    for failed in shared.pool.enqueue(shared, job) {
        shared.forget(failed.stream);
        shared.slots.release(failed.bytes);
        shared.send_nonblocking(
            failed.stream,
            FAILURE,
            &Failure::new("busy", "the worker could not start a thread").encode(),
        );
    }
}

fn params<T: Wire>(value: sw_guest_protocol::json::Value) -> Result<T, Problem> {
    T::decode(value).map_err(|DecodeError(message)| Problem::new("invalid_params", message))
}

/// Runs one JSON [`CALL`]: its JSON result, or why it failed as a whole.
#[cfg(test)]
pub(crate) fn dispatch(login: &Login, data: &[u8], cancel: &Cancel) -> Result<Vec<u8>, Problem> {
    dispatch_with_kind(login, CALL, data, cancel).map(|(_, body)| body)
}

/// Runs one call (`CALL` or `CALL_BIN`): its reply frame kind and bytes, or why it failed.
pub(crate) fn dispatch_with_kind(
    login: &Login,
    kind: u8,
    data: &[u8],
    cancel: &Cancel,
) -> Result<(u8, Vec<u8>), Problem> {
    let home = login.home.as_str();
    if kind == CALL_BIN {
        let (call, raw) =
            v2::decode_binary_call(data).map_err(|e| Problem::new("invalid_call", e.0))?;
        return match call.method.as_str() {
            "cas.put" => {
                let meta = params::<CasPutBinMeta>(call.params)?;
                fs_cas::put_bytes(home, &meta.root, &meta.digest, raw).map(|r| (RESULT, r.encode()))
            }
            "transfer.stage_write" => {
                let meta = params::<TransferStageWriteBinMeta>(call.params)?;
                fs_transfer::stage_write_bytes(
                    home,
                    &meta.root,
                    &meta.path,
                    &meta.stage_id,
                    meta.offset,
                    raw,
                )
                .map(|r| (RESULT, r.encode()))
            }
            "transfer.read" => {
                if !raw.is_empty() {
                    return Err(Problem::new(
                        "invalid_params",
                        "transfer.read does not accept a request binary payload",
                    ));
                }
                let req = params::<TransferReadReq>(call.params)?;
                let (meta, bytes) = fs_transfer::read_bytes(home, &req)?;
                let envelope = v2::encode_binary_envelope(&meta.encode(), &bytes)
                    .map_err(|e| Problem::new("reply_too_large", e.to_string()))?;
                Ok((RESULT_BIN, envelope))
            }
            other => Err(Problem::new(
                "unknown_method",
                format!("the worker does not serve binary {other:?}"),
            )),
        };
    }
    let call = v2::decode_call(data).map_err(|e| Problem::new("invalid_call", e.0))?;
    let body = match call.method.as_str() {
        "fs.read" => {
            fs_read::handle(home, &params::<ReadRequest>(call.params)?).map(|r| r.encode())
        }
        "fs.patch" => fs_patch::handle(home, &params::<PatchRequest>(call.params)?, cancel)
            .map(|r| r.encode()),
        "fs.search" => fs_search::handle(
            home,
            &login.path,
            login.rg.as_deref(),
            &params::<SearchRequest>(call.params)?,
        )
        .map(|r| r.encode()),
        "fs.stat" => fs_meta::stat(home, &params::<StatRequest>(call.params)?).map(|r| r.encode()),
        "fs.list" => fs_meta::list(home, &params::<ListRequest>(call.params)?).map(|r| r.encode()),
        "transfer.stat" => {
            fs_transfer::stat(home, &params::<TransferStatReq>(call.params)?).map(|r| r.encode())
        }
        "transfer.read" => {
            fs_transfer::read(home, &params::<TransferReadReq>(call.params)?).map(|r| r.encode())
        }
        "transfer.stage_write" => {
            fs_transfer::stage_write(home, &params::<TransferStageWriteReq>(call.params)?)
                .map(|r| r.encode())
        }
        "transfer.commit" => fs_transfer::commit(home, &params::<TransferCommitReq>(call.params)?)
            .map(|r| r.encode()),
        "transfer.abort" => {
            fs_transfer::abort(home, &params::<TransferAbortReq>(call.params)?).map(|r| r.encode())
        }
        "cas.manifest" => {
            fs_cas::manifest(home, &params::<CasManifestReq>(call.params)?).map(|r| r.encode())
        }
        "cas.missing" => {
            fs_cas::missing(home, &params::<CasMissingReq>(call.params)?).map(|r| r.encode())
        }
        "cas.put" => fs_cas::put(home, &params::<CasPutReq>(call.params)?).map(|r| r.encode()),
        "cas.apply" => {
            fs_cas::apply(home, &params::<CasApplyReq>(call.params)?).map(|r| r.encode())
        }
        "exec.warm" => exec_warm::handle(login, &params::<ExecRequest>(call.params)?, cancel)
            .map(|r| r.encode()),
        other => Err(Problem::new(
            "unknown_method",
            format!("the worker does not serve {other:?}"),
        )),
    }?;
    Ok((RESULT, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use sw_guest_protocol::mux::{CallError, MuxClient};
    use sw_guest_protocol::request::Ready;
    use sw_guest_protocol::wire::{ExecResponse, ReadItem, ReadResponse};

    const WAIT: Option<Duration> = Some(Duration::from_secs(20));

    struct TestShared {
        shared: Arc<Shared>,
        writer: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for TestShared {
        fn drop(&mut self) {
            self.shared.close();
            let (dropped, _) = self.shared.pool.drain_and_wait(SHUTDOWN_JOIN_BUDGET);
            for job in dropped {
                self.shared.forget(job.stream);
                self.shared.slots.release(job.bytes);
            }
            if let Some(writer) = self.writer.take() {
                let _ = writer.join();
            }
        }
    }

    fn shared_pair() -> (TestShared, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let writer_sock = ours.try_clone().unwrap();
        let shared = Arc::new(Shared {
            login: Login {
                home: "/".into(),
                user: "tester".into(),
                path: "/usr/bin:/bin".into(),
                rg: None,
            },
            socket: ours,
            outbox: Outbox::default(),
            calls: Mutex::new(HashMap::new()),
            calls_changed: Condvar::new(),
            slots: Slots::default(),
            pool: WorkerPool::default(),
        });
        let writer_shared = Arc::clone(&shared);
        let writer = std::thread::spawn(move || {
            writer_shared.write_loop(writer_sock, WRITE_DEADLINE);
        });
        (
            TestShared {
                shared,
                writer: Some(writer),
            },
            theirs,
        )
    }

    fn reply(stream: &mut UnixStream) -> (u32, u8, Vec<u8>) {
        let mut assembler = Assembler::new();
        loop {
            let (header, data) = v2::read_frame(stream).unwrap();
            if let Some(message) = assembler.push(header, data).unwrap() {
                return message;
            }
        }
    }

    #[test]
    fn a_cancelled_call_is_not_run_and_an_oversized_reply_fails_typed() {
        let (harness, mut theirs) = shared_pair();
        let shared = &harness.shared;
        let cancel = Cancel::default();
        cancel.cancel();
        let call = v2::encode_call("exec.warm", "", br#"{"argv":["touch","/tmp/x"]}"#);
        shared.answer(3, CALL, &call, &cancel);
        let (stream, kind, data) = reply(&mut theirs);
        assert_eq!((stream, kind), (3, FAILURE));
        assert_eq!(Failure::decode(&data).code, "cancelled");
        shared.send(5, RESULT, &vec![b' '; MAX_MESSAGE + 1]);
        let (stream, kind, data) = reply(&mut theirs);
        assert_eq!((stream, kind), (5, FAILURE));
        assert_eq!(Failure::decode(&data).code, "reply_too_large");
    }

    #[test]
    fn admission_is_bounded_before_a_thread_starts() {
        let slots = Slots::default();
        for _ in 0..MAX_ADMITTED {
            assert!(slots.admit(1));
        }
        assert!(!slots.admit(1), "past the call count");
        slots.release(1);
        assert!(!slots.admit(MAX_ADMITTED_BYTES), "past the byte count");
        assert!(slots.admit(1));
        let (harness, mut theirs) = shared_pair();
        let shared = &harness.shared;
        for _ in 0..MAX_ADMITTED {
            assert!(shared.slots.admit(0));
        }
        start(shared, 9, CALL, v2::encode_call("fs.read", "", b"{}"));
        let (stream, kind, data) = reply(&mut theirs);
        assert_eq!((stream, kind), (9, FAILURE));
        assert_eq!(Failure::decode(&data).code, "busy");
        assert!(shared.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn worker_outbox_bounds_writes_and_writer_deadline_unblocks_stalled_peer() {
        let outbox = Outbox::default();
        assert!(outbox.try_push(vec![0; MAX_QUEUED - 1]));
        assert!(
            !outbox.try_push(vec![0; 2]),
            "non-blocking push refuses past MAX_QUEUED without waiting"
        );
        assert!(
            !outbox.push_within(vec![0; 2], Duration::from_millis(20)),
            "timed push returns false if space does not free in time"
        );
        assert_eq!(outbox.pop().map(|f| f.len()), Some(MAX_QUEUED - 1));
        assert!(outbox.try_push(vec![7]));
        outbox.close();
        assert!(!outbox.try_push(vec![7]));
        assert!(!outbox.push_within(vec![7], Duration::from_secs(1)));
        assert_eq!(outbox.pop(), None);

        // When the peer never reads, admission refusals queued by `start` never block the reader
        // thread, and the writer thread's deadline closes the wedged worker cleanly.
        let (mut host, guest) = UnixStream::pair().unwrap();
        let login = Login {
            home: std::env::temp_dir().to_str().unwrap().into(),
            user: "tester".into(),
            path: "/usr/bin:/bin".into(),
            rg: None,
        };
        let server = std::thread::spawn(move || {
            serve_with_deadline(guest, login, Duration::from_millis(100));
        });
        // Send enough large-reply calls that the socket buffer fills up while host never reads.
        let noisy =
            r#"{"root":"","argv":["head","-c","262144","/dev/zero"],"max_output_bytes":262144}"#;
        let call = v2::encode_call("exec.warm", "", noisy.as_bytes());
        for stream in 1..=8 {
            if v2::write_message(&mut host, stream, CALL, &call).is_err() {
                break;
            }
        }
        // The worker writer hits its write deadline, closes the socket, and `serve` returns.
        server.join().unwrap();
    }

    #[test]
    fn calls_multiplex_and_a_blocked_step_does_not_hold_up_reads() {
        let base = std::env::temp_dir().join(format!("forge-worker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        std::fs::write(base.join("a.txt"), "alpha\n").unwrap();
        let fifo = base.join("gate");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let (host, guest) = UnixStream::pair().unwrap();
        let login = Login {
            home: base.to_str().unwrap().into(),
            user: "tester".into(),
            path: "/usr/local/bin:/usr/bin:/bin".into(),
            rg: fs_search::find_rg("/usr/local/bin:/usr/bin:/bin"),
        };
        let server = std::thread::spawn(move || serve(guest, login));
        let closer = host.try_clone().unwrap();
        let client = MuxClient::from_parts(
            host.try_clone().unwrap(),
            host,
            Ready::default(),
            Some(Box::new(move || {
                let _ = closer.shutdown(std::net::Shutdown::Both);
            })),
        )
        .unwrap();
        // The step blocks until the test opens the FIFO, after every read has answered.
        let gated = ExecRequest::from_json(br#"{"root":"","argv":["cat","gate"]}"#).unwrap();
        let blocked = client.start("exec.warm", "", &gated.encode()).unwrap();
        let read = ReadRequest {
            items: vec![ReadItem {
                path: "a.txt".into(),
                ..ReadItem::default()
            }],
            ..ReadRequest::default()
        };
        let pending: Vec<_> = (0..24)
            .map(|_| client.start("fs.read", "", &read.encode()).unwrap())
            .collect();
        for call in pending {
            let reply = ReadResponse::from_json(&call.wait(WAIT).unwrap()).unwrap();
            assert_eq!(reply.items[0].content, "alpha\n");
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "test: opening the FIFO releases the step"
        )]
        std::fs::write(&fifo, "released\n").unwrap();
        let done = ExecResponse::from_json(&blocked.wait(WAIT).unwrap()).unwrap();
        assert_eq!(
            (done.ok, done.steps[0].stdout.as_str()),
            (true, "released\n")
        );
        for (method, params, code) in [
            ("fs.rename", "{}", "unknown_method"),
            ("fs.read", r#"{"itemz":[]}"#, "invalid_params"),
            ("fs.read", r#"{"root":"../x","items":[]}"#, "escape_refused"),
        ] {
            match client.call(method, "", params.as_bytes(), WAIT) {
                Err(CallError::Failure(failure)) => assert_eq!(failure.code, code),
                other => panic!("{method}: {other:?}"),
            }
        }
        drop(client);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn worker_caches_rg_lookup_once_at_startup() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!("forge-worker-rg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let bin = base.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let fake_rg = bin.join("rg");
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        std::fs::write(&fake_rg, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_rg, std::fs::Permissions::from_mode(0o755)).unwrap();

        let login = Login::for_home(base.to_str().unwrap().into(), "tester".into());
        assert_eq!(login.rg.as_deref(), Some(fake_rg.to_str().unwrap()));
        // Calling dispatch reuses the cached rg binary without rescanning PATH.
        let req = v2::encode_call(
            "fs.search",
            "",
            &SearchRequest {
                root: String::new(),
                pattern: "needle".into(),
                engine: Some("rg".into()),
                ..SearchRequest::default()
            }
            .encode(),
        );
        let reply = dispatch(&login, &req, &Cancel::default()).unwrap();
        let decoded = sw_guest_protocol::wire::SearchResponse::from_json(&reply).unwrap();
        assert_eq!(decoded.engine, "rg");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn worker_pool_reuses_threads_and_caps_at_max_concurrent() {
        let (harness, mut theirs) = shared_pair();
        let shared = &harness.shared;
        theirs
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let msg = v2::encode_call("fs.stat", "", br#"{"root":"","path":"."}"#);
        for stream in 1..=32u32 {
            start(shared, stream, CALL, msg.clone());
        }
        for _ in 1..=32u32 {
            let (_, _, _) = reply(&mut theirs);
        }
        assert!(shared.pool.spawned_count() <= MAX_CONCURRENT);
        assert!(shared.pool.spawned_count() >= 1);
    }

    #[test]
    fn shutdown_returns_within_deadline_when_worker_is_blocked() {
        let pool = WorkerPool::default();
        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let started_t = Arc::clone(&started);
        let release_t = Arc::clone(&release);
        let handle = std::thread::spawn(move || {
            let mut st = started_t.0.lock().unwrap();
            *st = true;
            started_t.1.notify_all();
            drop(st);
            let guard = release_t.0.lock().unwrap();
            drop(release_t.1.wait_while(guard, |go| !*go).unwrap());
        });
        {
            let guard = started.0.lock().unwrap();
            drop(started.1.wait_while(guard, |ok| !*ok).unwrap());
        }
        {
            let mut st = pool.state.lock().unwrap();
            st.active = 1;
            st.handles.push(handle);
        }
        let (_, detached) = pool.drain_and_wait(Duration::from_millis(60));
        assert_eq!(detached, 1, "blocked worker must be detached at deadline");

        // Release the blocked thread so it exits cleanly after the test.
        let mut go = release.0.lock().unwrap();
        *go = true;
        release.1.notify_all();
        drop(go);
    }
}
