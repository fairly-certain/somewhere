//! Buffered non-PTY standard input for remote bundle `executor.run` calls.
//!
//! When a caller asks for `ExecIo::Stream` without a TTY or pre-populated `stdin`
//! (such as `sw exec --script`, `sw machine cp`, or commands over 2.4 KiB),
//! `/v1/terminal/{operation}` streams stdin chunks and closes stdin on EOF. Because
//! the bundle RPC protocol (`executor.run`) carries stdin as `WireStdin::Inline` or
//! `WireStdin::Streamed` alongside the initial request, [`buffered_stdin_session`]
//! collects stdin up to [`MAX_STREAMED_STDIN_BYTES`] until EOF, then dispatches
//! `executor.run` and streams `run.output` chunks back. All calls together collect at most
//! [`STDIN_BUDGET_BYTES`]; past that, a call's next chunk waits for room ([`StdinRoom`]).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_compute::{
    Action, Clock, ExecChunk, ExecControl, ExecIo, ExecSession, ExecStream, Executor, InstanceId,
    LookupContext, OperationContext, ProviderError, ProviderRefusal, RunReply, RunRequest,
    TerminalSize, reason,
};
use sw_kernel_types::{Disposition, EffectFuture};
use tokio::sync::{Notify, oneshot, watch};

use crate::remote::{Class, First, Remote, RunOutput, Shared, bounded, lock};
use crate::wire::{self, Asked, Bytes, PART, WireOp, WireStdin, method};

pub(crate) enum DispatchedRun {
    NotRunning(sw_compute::MachineState),
    Attach(sw_compute::TtyAttach),
    Output(Box<RunOutput>),
}

pub(crate) async fn dispatch_run(
    shared: &Arc<Shared>,
    instance: &InstanceId,
    wire_op: WireOp,
    class: Class,
    mut request: RunRequest,
    lease: Option<Arc<StdinLease>>,
) -> Result<DispatchedRun, ProviderError> {
    let stdin = request.stdin.take();
    let inline = stdin.as_ref().filter(|s| s.len() <= PART).cloned();
    let mut params = json!({"op": wire_op, "request": request});
    if let Some(inline) = inline {
        params["stdin"] = json!(WireStdin::Inline(Bytes(inline)));
    }
    let mut call = Remote::request(method::RUN, params);
    call.output = true;
    call.stdin = stdin.filter(|s| s.len() > PART);
    let (_, output) = shared.call(instance, class, call).await?;
    // The input is sent and freed, while the command may run for hours before its first output.
    drop(lease);
    let Some(mut output) = output else {
        return Err(wire::protocol_error("a run answered with no output stream"));
    };
    match output.first().await? {
        First::NotRunning(state) => Ok(DispatchedRun::NotRunning(state)),
        First::Attach(attach) => Ok(DispatchedRun::Attach(attach)),
        First::Output => Ok(DispatchedRun::Output(Box::new(output))),
    }
}

/// Maximum bytes buffered from `/v1/terminal/{operation}` stdin before dispatching a
/// non-PTY streaming `executor.run` call to a remote bundle (64 MiB).
const MAX_STREAMED_STDIN_BYTES: usize = 64 << 20;

/// Maximum time a deferred non-PTY streaming run waits without any stdin chunk or EOF before
/// failing fast so an abandoned client never holds a driver bulkhead permit indefinitely.
const STDIN_IDLE_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);

/// Most bytes of streamed standard input held at once, whatever the number of calls (512 MiB).
/// A cloud instance runs 64 commands at once, and 64 full inputs would be 4 GiB.
const STDIN_BUDGET_BYTES: usize = 512 << 20;

static STDIN_ROOM: StdinRoom = StdinRoom::new(STDIN_BUDGET_BYTES);

/// A byte budget shared by the calls that are collecting standard input.
///
/// Nobody says how much input is coming, so a call takes room as its chunks arrive. If every
/// call could take a part of what is left, they could all end up waiting for each other. So a
/// chunk is let in only while the call that holds the most could still grow to
/// [`MAX_STREAMED_STDIN_BYTES`]: that call never waits, and what it gives back is room for any
/// other.
#[derive(Debug)]
struct RoomState {
    by_id: BTreeMap<u64, usize>,
    used: usize,
}

#[derive(Debug)]
struct StdinRoom {
    total: usize,
    held: Mutex<RoomState>,
    freed: Notify,
}

/// What [`StdinRoom::take`] says of one chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taken {
    Held,
    NoRoom,
    PastLimit,
}

impl StdinRoom {
    const fn new(total: usize) -> Self {
        assert!(total >= MAX_STREAMED_STDIN_BYTES);
        Self {
            total,
            held: Mutex::new(RoomState {
                by_id: BTreeMap::new(),
                used: 0,
            }),
            freed: Notify::const_new(),
        }
    }

    fn lease(&'static self) -> Arc<StdinLease> {
        let mut state = lock(&self.held);
        let id = state.by_id.last_key_value().map_or(0, |(last, _)| last + 1);
        state.by_id.insert(id, 0);
        Arc::new(StdinLease { room: self, id })
    }

    fn take(&self, id: u64, more: usize) -> Taken {
        if more == 0 {
            return Taken::Held;
        }
        let mut state = lock(&self.held);
        let mine = state
            .by_id
            .get(&id)
            .copied()
            .unwrap_or(0)
            .saturating_add(more);
        if mine > MAX_STREAMED_STDIN_BYTES {
            return Taken::PastLimit;
        }
        let Some(used) = state.used.checked_add(more) else {
            return Taken::NoRoom;
        };
        let Some(left) = self.total.checked_sub(used) else {
            return Taken::NoRoom;
        };
        let most = state.by_id.values().copied().fold(mine, usize::max);
        if left + most < MAX_STREAMED_STDIN_BYTES {
            return Taken::NoRoom;
        }
        state.by_id.insert(id, mine);
        state.used = used;
        Taken::Held
    }
}

/// One call's part of a [`StdinRoom`], given back when the last holder of its bytes drops it.
#[derive(Debug)]
pub(crate) struct StdinLease {
    room: &'static StdinRoom,
    id: u64,
}

impl Drop for StdinLease {
    fn drop(&mut self) {
        let mut state = lock(&self.room.held);
        if let Some(prev) = state.by_id.remove(&self.id) {
            state.used = state.used.saturating_sub(prev);
        }
        drop(state);
        self.room.freed.notify_waiters();
    }
}

/// Releases reserved room on drop unless committed after appending bytes to the open buffer.
struct RoomGuard {
    lease: Arc<StdinLease>,
    reserved: usize,
}

impl RoomGuard {
    fn commit(mut self) {
        self.reserved = 0;
    }
}

impl Drop for RoomGuard {
    fn drop(&mut self) {
        if self.reserved == 0 {
            return;
        }
        let mut state = lock(&self.lease.room.held);
        if let Some(entry) = state.by_id.get_mut(&self.lease.id) {
            let released = (*entry).min(self.reserved);
            *entry -= released;
            state.used = state.used.saturating_sub(released);
        }
        drop(state);
        self.lease.room.freed.notify_waiters();
    }
}

/// What the side that waits for the input can see of the side that writes it.
#[derive(Debug, Default)]
struct StdinProgress {
    activity: Notify,
    /// Chunks that wait for room now: a call that has one is not idle.
    blocked: AtomicUsize,
}

struct Blocked<'a>(&'a StdinProgress);

impl<'a> Blocked<'a> {
    fn new(progress: &'a StdinProgress) -> Self {
        progress.blocked.fetch_add(1, Ordering::AcqRel);
        Self(progress)
    }
}

impl Drop for Blocked<'_> {
    fn drop(&mut self) {
        self.0.blocked.fetch_sub(1, Ordering::AcqRel);
        self.0.activity.notify_one();
    }
}

/// Collected input, and the room it takes.
struct Collected {
    bytes: Vec<u8>,
    lease: Arc<StdinLease>,
}

struct OpenStdin {
    collected: Collected,
    tx: oneshot::Sender<Collected>,
}

/// The input as it is collected; `None` once it is closed.
struct StdinBuffer(Option<OpenStdin>);

impl StdinBuffer {
    fn close(&mut self) {
        if let Some(open) = self.0.take() {
            let _ = open.tx.send(open.collected);
        }
    }
}

impl Drop for StdinBuffer {
    fn drop(&mut self) {
        self.close();
    }
}

struct BufferedStdinControl {
    buffer: Arc<Mutex<StdinBuffer>>,
    progress: Arc<StdinProgress>,
    /// Closed once nothing waits for the input any more.
    wanted: watch::Receiver<()>,
}

/// The end that waits for a [`BufferedStdinControl`]'s input.
struct StdinReader {
    rx: oneshot::Receiver<Collected>,
    progress: Arc<StdinProgress>,
    _wanted: watch::Sender<()>,
    _unread: Unread,
}

/// Drops the input, and gives its room back, when nothing waits for it any more. The control
/// lives as long as the client's connection, which a client that stalled can keep open for ever.
struct Unread(Weak<Mutex<StdinBuffer>>);

impl Drop for Unread {
    fn drop(&mut self) {
        if let Some(buffer) = self.0.upgrade() {
            let unread = lock(&buffer).0.take();
            drop(unread);
        }
    }
}

fn buffered_stdin(room: &'static StdinRoom) -> (BufferedStdinControl, StdinReader) {
    let (tx, rx) = oneshot::channel();
    let (keep, wanted) = watch::channel(());
    let progress = Arc::new(StdinProgress::default());
    let buffer = Arc::new(Mutex::new(StdinBuffer(Some(OpenStdin {
        collected: Collected {
            bytes: Vec::new(),
            lease: room.lease(),
        },
        tx,
    }))));
    let unread = Unread(Arc::downgrade(&buffer));
    let control = BufferedStdinControl {
        buffer,
        progress: progress.clone(),
        wanted,
    };
    let reader = StdinReader {
        rx,
        progress,
        _wanted: keep,
        _unread: unread,
    };
    (control, reader)
}

fn already_closed() -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: "standard input is already closed".into(),
    }
}

fn past_limit() -> ProviderError {
    ProviderRefusal::new(
        reason::SW_PROVIDER_FAILED,
        format!(
            "streamed standard input exceeds the {} MiB limit",
            MAX_STREAMED_STDIN_BYTES >> 20
        ),
    )
    .action(Action::EXEC)
    .into()
}

impl BufferedStdinControl {
    /// Takes room for `more` bytes of this call, waiting while other calls have it.
    async fn take_room(&self, more: usize) -> Result<RoomGuard, ProviderError> {
        let lease = lock(&self.buffer)
            .0
            .as_ref()
            .map(|open| open.collected.lease.clone())
            .ok_or_else(already_closed)?;
        let mut blocked = None;
        loop {
            let freed = lease.room.freed.notified();
            tokio::pin!(freed);
            // Registered before the look, so room freed in between is not missed.
            freed.as_mut().enable();
            match lease.room.take(lease.id, more) {
                Taken::Held => {
                    return Ok(RoomGuard {
                        lease,
                        reserved: more,
                    });
                }
                Taken::PastLimit => return Err(past_limit()),
                Taken::NoRoom => {}
            }
            if blocked.is_none() {
                tracing::info!(bytes = more, "bundle.stdin_waits_for_room");
                blocked = Some(Blocked::new(&self.progress));
            }
            let mut wanted = self.wanted.clone();
            tokio::select! {
                biased;
                _ = wanted.changed() => return Err(already_closed()),
                () = freed => {}
            }
        }
    }
}

impl ExecControl for BufferedStdinControl {
    fn write_stdin(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move {
            let guard = self.take_room(bytes.len()).await?;
            let wrote = {
                let mut buf = lock(&self.buffer);
                if let Some(open) = buf.0.as_mut() {
                    if open.collected.bytes.is_empty() {
                        open.collected.bytes = bytes;
                    } else {
                        open.collected.bytes.extend_from_slice(&bytes);
                    }
                    true
                } else {
                    false
                }
            };
            if !wrote {
                drop(guard);
                return Err(already_closed());
            }
            guard.commit();
            self.progress.activity.notify_one();
            Ok(())
        })
    }

    fn resize(&self, _size: TerminalSize) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async { Ok(()) })
    }

    fn close_stdin(&self) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move {
            lock(&self.buffer).close();
            Ok(())
        })
    }
}

fn stdin_wait_timeout(machine: &str, span: SignedDuration, why: &str) -> ProviderError {
    let secs = if span.is_positive() {
        span.as_secs().max(1)
    } else {
        0
    };
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_TIMEOUT,
        message: format!("timed out waiting for streamed stdin on {machine}: {why} {secs} s"),
    }
}

/// Waits for `stdin` to end, resetting the `idle_timeout` whenever a chunk arrives and bounding
/// the total wait by `total_timeout`. A chunk that waits for room keeps the call from being idle.
async fn await_stdin(
    stdin: StdinReader,
    clock: &dyn Clock,
    total_timeout: SignedDuration,
    idle_timeout: SignedDuration,
    machine: &str,
) -> Result<Option<Collected>, ProviderError> {
    let StdinReader {
        mut rx,
        progress,
        _wanted,
        _unread,
    } = stdin;
    let total_deadline = clock
        .now()
        .checked_add(total_timeout)
        .unwrap_or(Timestamp::MAX);
    enum Step {
        Done(Option<Collected>),
        Activity,
    }
    loop {
        let blocked = progress.blocked.load(Ordering::Acquire) > 0;
        let remaining = total_deadline.duration_since(clock.now());
        if !remaining.is_positive() {
            let why = if blocked {
                "other commands' input took all the room there is for it, past the overall timeout of"
            } else {
                "it did not end within the overall timeout of"
            };
            return Err(stdin_wait_timeout(machine, total_timeout, why));
        }
        let step = idle_timeout.min(remaining);
        let outcome = bounded(clock, step, async {
            tokio::select! {
                biased;
                res = &mut rx => Step::Done(res.ok()),
                () = progress.activity.notified() => Step::Activity,
            }
        })
        .await;
        match outcome {
            Some(Step::Done(collected)) => return Ok(collected),
            Some(Step::Activity) => {}
            None if step < idle_timeout || progress.blocked.load(Ordering::Acquire) > 0 => {}
            None => {
                let why = "no input or EOF arrived within";
                return Err(stdin_wait_timeout(machine, step, why));
            }
        }
    }
}

struct PendingRemoteRun {
    stdin: StdinReader,
    shared: Arc<Shared>,
    instance: InstanceId,
    wire_op: WireOp,
    class: Class,
    request: RunRequest,
}

enum DeferredRunState {
    WaitingStdin(Box<PendingRemoteRun>),
    Running(Box<RunOutput>),
    Done,
}

struct DeferredRunStream {
    state: DeferredRunState,
}

impl DeferredRunStream {
    async fn next_chunk(&mut self) -> Option<Result<ExecChunk, ProviderError>> {
        loop {
            match std::mem::replace(&mut self.state, DeferredRunState::Done) {
                DeferredRunState::Done => return None,
                DeferredRunState::Running(mut output) => {
                    let next = output.next_chunk().await;
                    if next.is_some() {
                        self.state = DeferredRunState::Running(output);
                    }
                    return next;
                }
                DeferredRunState::WaitingStdin(pending) => {
                    let PendingRemoteRun {
                        stdin,
                        shared,
                        instance,
                        wire_op,
                        class,
                        mut request,
                    } = *pending;
                    let machine = request.machine.clone();
                    let Some(configured) = shared.configured(&instance) else {
                        return Some(Err(ProviderRefusal::new(
                            reason::SW_PROVIDER_CONFIGURATION,
                            format!("the {instance} instance is not configured in this daemon"),
                        )
                        .action(Action::EXEC)
                        .into()));
                    };
                    let clock = configured.clock.clone();
                    let now = clock.now();
                    let requested = now.checked_add(request.timeout).unwrap_or(Timestamp::MAX);
                    let total_deadline = wire_op
                        .deadline
                        .map_or(requested, |limit| limit.min(requested));
                    let total_timeout = total_deadline.duration_since(now);
                    let collected = match await_stdin(
                        stdin,
                        clock.as_ref(),
                        total_timeout,
                        STDIN_IDLE_TIMEOUT,
                        &machine,
                    )
                    .await
                    {
                        Ok(collected) => collected,
                        Err(err) => return Some(Err(err)),
                    };
                    let lease = collected.map(|Collected { bytes, lease }| {
                        request.stdin = (!bytes.is_empty()).then_some(bytes);
                        lease
                    });
                    match dispatch_run(&shared, &instance, wire_op, class, request, lease).await {
                        Ok(DispatchedRun::Output(output)) => {
                            self.state = DeferredRunState::Running(output);
                        }
                        Ok(DispatchedRun::Attach(_)) => {
                            return Some(Err(wire::protocol_error(
                                "non-PTY buffered stdin run unexpectedly returned a PTY attach descriptor",
                            )));
                        }
                        Ok(DispatchedRun::NotRunning(state)) => {
                            return Some(Err(ProviderError::Refused(Box::new(
                                ProviderRefusal::new(
                                    reason::SW_PROVIDER_FAILED,
                                    format!(
                                        "{machine} is {state}, not running; start it with machine.start.v1 first"
                                    ),
                                )
                                .action(Action::EXEC)
                                .resource(machine),
                            ))));
                        }
                        Err(err) => return Some(Err(err)),
                    }
                }
            }
        }
    }
}

impl ExecStream for DeferredRunStream {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        Box::pin(self.next_chunk())
    }
}

/// Builds an interactive [`ExecSession`] whose control buffers non-PTY stdin until EOF
/// and then dispatches the bundle's `executor.run` call.
pub(crate) fn buffered_stdin_session(
    shared: Arc<Shared>,
    instance: InstanceId,
    wire_op: WireOp,
    class: Class,
    request: RunRequest,
) -> ExecSession {
    let (control, stdin) = buffered_stdin(&STDIN_ROOM);
    let stream = DeferredRunStream {
        state: DeferredRunState::WaitingStdin(Box::new(PendingRemoteRun {
            stdin,
            shared,
            instance,
            wire_op,
            class,
            request,
        })),
    };
    ExecSession::interactive(Box::new(stream), Box::new(control))
}

impl Executor for Remote {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
            if request.terminal.is_some() && !self.shared.provider.tty_attach {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("the {} provider does not support terminals", self.instance),
                )
                .action(Action::EXEC)
                .constraint("exec: no terminal")
                .into());
            }
            let wire_op = WireOp::from(op);
            let class = Self::write(op, Action::EXEC);
            if request.io == ExecIo::Stream && request.terminal.is_none() && request.stdin.is_none()
            {
                return Ok(RunReply::Ran(buffered_stdin_session(
                    self.shared.clone(),
                    self.instance.clone(),
                    wire_op,
                    class,
                    request,
                )));
            }
            if request.io == ExecIo::Stream && request.terminal.is_some() && request.stdin.is_none()
            {
                return crate::remote_tty::interactive_bundle_session(
                    self.shared.clone(),
                    self.instance.clone(),
                    wire_op,
                    class,
                    request,
                )
                .await;
            }
            match dispatch_run(&self.shared, &self.instance, wire_op, class, request, None).await? {
                DispatchedRun::NotRunning(state) => Ok(RunReply::NotRunning { state }),
                DispatchedRun::Attach(_) => Err(wire::protocol_error(
                    "non-interactive run unexpectedly returned a PTY attach descriptor",
                )),
                DispatchedRun::Output(output) => Ok(RunReply::Ran(ExecSession::stream(output))),
            }
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            let mut request = request.clone();
            request.stdin = None;
            self.lookup(at, Asked::Run(request)).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_compute::ManualClock;

    #[tokio::test]
    async fn await_stdin_times_out_when_abandoned_without_eof() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let (control, stdin) = buffered_stdin(room(STDIN_BUDGET_BYTES));

        let mut wait = Box::pin(await_stdin(
            stdin,
            clock.as_ref(),
            SignedDuration::from_secs(300),
            STDIN_IDLE_TIMEOUT,
            "boat/ml-doubt-seq",
        ));
        assert!(crate::remote::tests::waits(&mut wait).await);

        // Advance past STDIN_IDLE_TIMEOUT (30 s) without any write or EOF.
        clock.advance(STDIN_IDLE_TIMEOUT);
        let err = wait
            .await
            .err()
            .expect("abandoned stdin wait must time out");
        assert!(
            matches!(&err, ProviderError::Failed { reason, .. } if *reason == reason::SW_PROVIDER_TIMEOUT),
            "expected SW_PROVIDER_TIMEOUT, got {err:?}"
        );
        drop(control);
    }

    #[tokio::test]
    async fn await_stdin_resets_idle_timer_on_chunk_activity_and_enforces_total_timeout() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let (control, stdin) = buffered_stdin(room(STDIN_BUDGET_BYTES));

        let mut wait = Box::pin(await_stdin(
            stdin,
            clock.as_ref(),
            SignedDuration::from_secs(75),
            STDIN_IDLE_TIMEOUT,
            "boat/ml-doubt-seq",
        ));
        assert!(crate::remote::tests::waits(&mut wait).await);

        // Chunks arriving every 20 s keep the idle timer alive past 30 s total.
        clock.advance(SignedDuration::from_secs(20));
        control.write_stdin(b"part1-".to_vec()).await.unwrap();
        assert!(crate::remote::tests::waits(&mut wait).await);

        clock.advance(SignedDuration::from_secs(20));
        control.write_stdin(b"part2".to_vec()).await.unwrap();
        assert!(crate::remote::tests::waits(&mut wait).await);

        // EOF delivers the full assembled stdin.
        control.close_stdin().await.unwrap();
        let collected = wait.await.expect("chunked upload should complete");
        assert_eq!(collected.expect("input").bytes, b"part1-part2");
    }

    #[tokio::test]
    async fn await_stdin_enforces_overall_timeout_even_with_chunk_activity() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let (control, stdin) = buffered_stdin(room(STDIN_BUDGET_BYTES));

        let mut wait = Box::pin(await_stdin(
            stdin,
            clock.as_ref(),
            SignedDuration::from_secs(45),
            STDIN_IDLE_TIMEOUT,
            "boat/ml-doubt-seq",
        ));
        assert!(crate::remote::tests::waits(&mut wait).await);

        clock.advance(SignedDuration::from_secs(25));
        control.write_stdin(b"chunk".to_vec()).await.unwrap();
        assert!(crate::remote::tests::waits(&mut wait).await);

        // Total elapsed reaches 45 s (overall timeout < 30 s idle window remaining).
        clock.advance(SignedDuration::from_secs(20));
        let err = wait.await.err().expect("overall timeout must fire");
        assert!(
            matches!(&err, ProviderError::Failed { reason, .. } if *reason == reason::SW_PROVIDER_TIMEOUT),
            "expected SW_PROVIDER_TIMEOUT, got {err:?}"
        );
        drop(control);
    }

    const MIB: usize = 1 << 20;

    fn room(total: usize) -> &'static StdinRoom {
        Box::leak(Box::new(StdinRoom::new(total)))
    }

    fn held(room: &StdinRoom) -> usize {
        let state = lock(&room.held);
        let sum = state.by_id.values().sum::<usize>();
        assert_eq!(state.used, sum, "running used drifted from map sum");
        state.used
    }

    /// Ten calls that need 60 MiB each, in chunks that interleave, share room for two of them.
    /// Every one must finish, and what is held must stay within the budget throughout. On the
    /// paused clock, calls that all wait for each other run the timeout out at once.
    #[tokio::test(start_paused = true)]
    async fn calls_that_need_more_than_what_is_left_all_finish_within_the_budget() {
        let room = room(128 * MIB);
        let mut calls = tokio::task::JoinSet::new();
        (0..10).for_each(|n| {
            calls.spawn(async move {
                let (control, stdin) = buffered_stdin(room);
                for _ in 0..15 {
                    control
                        .write_stdin(vec![n; 4 * MIB])
                        .await
                        .expect("a chunk");
                    assert!(held(room) <= 128 * MIB);
                    tokio::task::yield_now().await;
                }
                control.close_stdin().await.expect("eof");
                let got = stdin.rx.await.expect("input");
                assert_eq!(got.bytes.len(), 60 * MIB);
                assert!(got.bytes.iter().all(|b| *b == n));
            });
        });
        tokio::time::timeout(std::time::Duration::from_secs(60), calls.join_all())
            .await
            .expect("no call may wait for ever");
        assert_eq!(held(room), 0);
    }

    #[tokio::test]
    async fn a_chunk_waits_for_room_and_the_wait_is_not_idleness() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let room = room(MAX_STREAMED_STDIN_BYTES);
        let (first, first_stdin) = buffered_stdin(room);
        first.write_stdin(vec![1; MIB]).await.expect("room");
        let (second, stdin) = buffered_stdin(room);
        let mut write = second.write_stdin(b"late".to_vec());
        assert!(crate::remote::tests::waits(&mut write).await);
        let mut wait = Box::pin(await_stdin(
            stdin,
            clock.as_ref(),
            SignedDuration::from_secs(300),
            STDIN_IDLE_TIMEOUT,
            "boat/builder",
        ));
        assert!(crate::remote::tests::waits(&mut wait).await);
        for _ in 0..3 {
            clock.advance(STDIN_IDLE_TIMEOUT);
            assert!(crate::remote::tests::waits(&mut wait).await);
        }
        assert!(crate::remote::tests::waits(&mut write).await);

        // The first call's input goes to its command, and the room with it.
        first.close_stdin().await.expect("eof");
        drop(first_stdin.rx.await.expect("input"));
        write.await.expect("room for the second");
        second.close_stdin().await.expect("eof");
        let got = wait.await.expect("in time").expect("input");
        assert_eq!(got.bytes, b"late");
    }

    #[tokio::test]
    async fn a_chunk_that_waits_for_room_ends_with_its_call() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let room = room(MAX_STREAMED_STDIN_BYTES);
        let (first, _first_stdin) = buffered_stdin(room);
        first.write_stdin(vec![1; MIB]).await.expect("room");
        let (second, stdin) = buffered_stdin(room);
        let mut write = second.write_stdin(b"never".to_vec());
        assert!(crate::remote::tests::waits(&mut write).await);
        let mut wait = Box::pin(await_stdin(
            stdin,
            clock.as_ref(),
            SignedDuration::from_secs(10),
            STDIN_IDLE_TIMEOUT,
            "boat/builder",
        ));
        assert!(crate::remote::tests::waits(&mut wait).await);
        clock.advance(SignedDuration::from_secs(10));
        let err = wait.await.err().expect("the overall timeout");
        assert!(err.to_string().contains("took all the room"), "{err}");
        write.await.expect_err("nothing wants the input any more");
        assert_eq!(held(room), MIB);
    }

    /// A client that stalls keeps its connection, and with it the control, open.
    #[tokio::test]
    async fn a_call_that_timed_out_gives_its_room_back_while_its_client_stays() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let room = room(MAX_STREAMED_STDIN_BYTES);
        let (control, stdin) = buffered_stdin(room);
        control
            .write_stdin(vec![1; MAX_STREAMED_STDIN_BYTES])
            .await
            .expect("room");
        let mut wait = Box::pin(await_stdin(
            stdin,
            clock.as_ref(),
            SignedDuration::from_secs(300),
            STDIN_IDLE_TIMEOUT,
            "boat/builder",
        ));
        assert!(crate::remote::tests::waits(&mut wait).await);
        clock.advance(STDIN_IDLE_TIMEOUT);
        wait.await.err().expect("no end of the input came");
        assert_eq!(held(room), 0);
        control
            .write_stdin(b"late".to_vec())
            .await
            .expect_err("nothing reads it");
        assert_eq!(held(room), 0);
    }

    #[tokio::test]
    async fn input_past_one_calls_limit_is_refused_and_not_waited_for() {
        let (control, _stdin) = buffered_stdin(room(STDIN_BUDGET_BYTES));
        control
            .write_stdin(vec![0; MAX_STREAMED_STDIN_BYTES])
            .await
            .expect("up to the limit");
        let err = control.write_stdin(vec![0]).await.expect_err("past it");
        assert!(err.to_string().contains("64 MiB limit"), "{err}");
    }

    #[tokio::test]
    async fn zero_byte_write_does_not_block_when_room_is_full() {
        let room = room(MAX_STREAMED_STDIN_BYTES);
        let (first, _first_stdin) = buffered_stdin(room);
        first.write_stdin(vec![1; MIB]).await.expect("room");
        let (second, _second_stdin) = buffered_stdin(room);
        second
            .write_stdin(Vec::new())
            .await
            .expect("zero-byte write must not block");
        assert_eq!(held(room), MIB);
    }

    #[tokio::test]
    async fn write_stdin_racing_close_stdin_releases_reservation() {
        let room = room(MAX_STREAMED_STDIN_BYTES);
        // Deterministic TOCTOU: reserve, close before commit, drop guard while receiver still lives.
        let (control, stdin) = buffered_stdin(room);
        let guard = control.take_room(MIB).await.expect("reserve");
        assert_eq!(held(room), MIB);
        control.close_stdin().await.expect("close");
        drop(guard);
        assert_eq!(held(room), 0);
        assert!(stdin.rx.await.expect("open").bytes.is_empty());

        // Concurrent write/close stress must leave zero leaked bytes.
        for _ in 0..64 {
            let (c, s) = buffered_stdin(room);
            let c1 = Arc::new(c);
            let c2 = Arc::clone(&c1);
            let w = tokio::spawn(async move { c1.write_stdin(vec![7; MIB]).await });
            let e = tokio::spawn(async move { c2.close_stdin().await });
            let _ = w.await.expect("write task");
            e.await.expect("close task").expect("close");
            drop(s.rx.await.expect("collected"));
            assert_eq!(held(room), 0);
        }
    }

    #[test]
    fn expired_stdin_timeout_reports_zero_seconds_instead_of_one() {
        let zero = stdin_wait_timeout("vm-1", SignedDuration::ZERO, "past deadline of");
        assert!(zero.to_string().ends_with("0 s"), "{zero}");
        let neg = stdin_wait_timeout("vm-1", SignedDuration::from_secs(-5), "past deadline of");
        assert!(neg.to_string().ends_with("0 s"), "{neg}");
        let subsec = stdin_wait_timeout("vm-1", SignedDuration::from_millis(250), "within");
        assert!(subsec.to_string().ends_with("1 s"), "{subsec}");
    }
}
