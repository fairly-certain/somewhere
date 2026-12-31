//! The event streams (rust-r2.md, "forge-transport"; fixtures decision 33): `/v1/events` and
//! `/v1/operations/{id}/events` as server-sent events. Each frame is one journal entry: `id`
//! is its cursor, `event` its kind and `data` the Entry.
//!
//! - **The ring.** Each entry's frame is encoded once, by the first stream that sends it,
//!   and kept by its sequence in a ring of the newest [`RING`] that every stream reads, so
//!   every other stream sends the same bytes rather than a copy.
//! - **The acknowledged bucket.** A stream is pulled by its connection: the server asks for
//!   the next frame only once the connection has taken the last. A stream's charge is its
//!   backlog, the frames published after the last one its connection took, and a frame is
//!   acknowledged when the connection takes it. A stream whose backlog is past its bucket
//!   when it next reads is told to resnapshot rather than sent the frames it missed.
//! - **Resnapshots.** A cursor the log cannot continue from, because it is another
//!   authority's, an earlier epoch's, older than the feed holds or past the log's end, and a
//!   stream past its bucket, receive one `resnapshot` frame. Its data names the cursor to
//!   read the View at, the View and its budget, and the stream then continues from that
//!   cursor. The bounded snapshot is the View page itself, read with `GET /v1/views`, so no
//!   frame is larger than one entry and raw output never travels in one.
//! - Without a cursor, `/v1/events` starts at the newest entry and an Operation's stream
//!   starts with its whole journal. An idle stream sends a keep-alive comment.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::io::Write as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use serde::Serialize;
use sw_core::{Committed, Daemon, Feed, Follow};
use sw_kernel::{
    Body as EntryBody, Budget, Code, ContextId, Cursor, Entry, EntryKind, OperationId, Principal,
    Refusal, Seq, ViewRequest, reason as kernel_reason,
};

use crate::errors;
use crate::stream_metrics::{MAX_LAG_BYTES, StreamGuard, StreamRegistry};

/// How many encoded frames the streams share: as many as the feed keeps.
pub const RING: usize = Feed::CAPACITY;

/// How many frames a stream takes from the feed at a time.
const BATCH: usize = 64;

/// The budget a resnapshot frame names: the fleet View's 16 KiB.
const SNAPSHOT_BYTES: usize = 16 << 10;

/// How the streams are bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamConfig {
    /// The frames a subscriber may leave unread before it is told to resnapshot. At most
    /// the ring's size, which the feed also keeps.
    pub bucket: usize,
    /// Per-subscriber byte lag bound before a slow stream is cut with a resnapshot event (F27).
    pub max_lag_bytes: usize,
    /// How often an idle event stream sends a keep-alive comment.
    pub keep_alive: Duration,
    /// Raw output streams served at once; another is refused as an empty bucket.
    pub output_streams: usize,
    /// How often a raw output follow reads again.
    pub output_poll: Duration,
    /// How long one raw output read may take before the stream ends with an error frame.
    pub output_read: Duration,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            bucket: RING,
            max_lag_bytes: MAX_LAG_BYTES,
            keep_alive: Duration::from_secs(15),
            output_streams: 16,
            output_poll: Duration::from_secs(1),
            output_read: Duration::from_secs(30),
        }
    }
}

/// The text of an entry's frame.
pub fn entry_frame(at: &Cursor, entry: &Entry) -> Result<Vec<u8>, serde_json::Error> {
    // Compact JSON escapes every line break inside a string, so the data is one line.
    let mut frame = Vec::with_capacity(128);
    // Writing to a Vec cannot fail.
    let _ = write!(frame, "id: {at}\nevent: {}\ndata: ", entry.kind().as_str());
    serde_json::to_writer(&mut frame, entry)?;
    frame.extend_from_slice(b"\n\n");
    Ok(frame)
}

/// A comment frame, which an event stream's reader skips. A line break in `text` becomes a
/// space, since an event stream ends a line at a carriage return, a line feed or the pair.
pub fn comment_frame(text: &str) -> Vec<u8> {
    let line = text.replace("\r\n", " ").replace(['\r', '\n'], " ");
    format!(": {line}\n\n").into_bytes()
}

/// A resnapshot frame's data: the cursor to read the View at and resume after, the View and
/// its budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Resnapshot {
    pub cursor: String,
    pub view: String,
    pub budget: Budget,
}

/// The text of a resnapshot frame naming `at` and `view`.
pub fn resnapshot_frame(at: &Cursor, view: &str) -> Result<Vec<u8>, serde_json::Error> {
    let snapshot = Resnapshot {
        cursor: at.to_string(),
        view: view.to_owned(),
        budget: Budget {
            rows: None,
            bytes: Some(SNAPSHOT_BYTES),
        },
    };
    let mut frame = Vec::with_capacity(128);
    let _ = write!(
        frame,
        "id: {at}\nevent: {}\ndata: ",
        EntryKind::Resnapshot.as_str()
    );
    serde_json::to_writer(&mut frame, &snapshot)?;
    frame.extend_from_slice(b"\n\n");
    Ok(frame)
}

/// The encoded frames every stream sends from. Slot `seq mod RING` keeps the newest frame
/// that falls to it, so an older entry a lagging stream reads never evicts a newer one.
#[derive(Debug)]
pub(crate) struct Frames {
    slots: Mutex<Vec<Option<(Cursor, Bytes)>>>,
}

impl Frames {
    pub(crate) fn new() -> Self {
        Self {
            slots: Mutex::new(vec![None; RING]),
        }
    }

    /// The frame of `entry` at `at`, encoded once.
    pub(crate) fn frame(&self, at: Cursor, entry: &Entry) -> Result<Bytes, serde_json::Error> {
        let slot = usize::try_from(at.seq.get() % RING as u64).unwrap_or(0);
        if let Some((held, frame)) = self.slots().get(slot).and_then(Option::as_ref)
            && *held == at
        {
            return Ok(frame.clone());
        }
        let frame = Bytes::from(entry_frame(&at, entry)?);
        let mut slots = self.slots();
        if let Some(place) = slots.get_mut(slot) {
            let newer = match place {
                Some((held, _)) => {
                    held.authority != at.authority || held.epoch != at.epoch || held.seq < at.seq
                }
                None => true,
            };
            if newer {
                *place = Some((at, frame.clone()));
            }
        }
        Ok(frame)
    }

    fn slots(&self) -> std::sync::MutexGuard<'_, Vec<Option<(Cursor, Bytes)>>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a stream follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Subject {
    /// Every entry; a resnapshot names this View.
    All,
    /// One Operation's journal; a resnapshot names the operation View.
    Operation(OperationId),
}

/// Maximum cached `(context, is_daemon)` operation entries per subscriber before pruning.
const MAX_OP_CONTEXT_CACHE: usize = 4096;

/// One subscriber: its position in the log and the frames ready for its connection.
struct Follower {
    daemon: Daemon,
    frames: Arc<Frames>,
    config: StreamConfig,
    subject: Subject,
    context: Option<ContextId>,
    view: String,
    position: Seq,
    ready: VecDeque<(Seq, Bytes)>,
    ready_bytes: usize,
    /// Historical replay frames from `start_operation` still in `ready` (never charged to lag).
    replay_remaining: usize,
    pending_resnapshot: bool,
    /// Incremental lag scan cursor and running tallies for entries in `Feed` ahead of `position`
    /// while `ready` is draining, avoiding O(BATCH * bucket) rescans (F27).
    lag_scanned_seq: Seq,
    lag_pending_bytes: usize,
    lag_pending_frames: usize,
    changes: tokio::sync::watch::Receiver<Option<Cursor>>,
    op_contexts: HashMap<OperationId, (ContextId, bool)>,
    guard: StreamGuard,
}

/// A stream about to start: where it starts, and the frames it sends first.
pub(crate) struct Start {
    pub(crate) position: Seq,
    pub(crate) first: Vec<(Seq, Bytes)>,
    pub(crate) is_resnapshot: bool,
}

impl Follower {
    /// Resolves whether an entry on `Subject::All` belongs to `self.context` (or is a
    /// positively identified default-context daemon system Operation). Unknown or failed
    /// lookups are NEVER cached as global and are suppressed to prevent cross-context leaks.
    async fn visible_in_context(&mut self, entry: &Entry) -> bool {
        let Some(target_ctx) = self.context.as_ref() else {
            return true;
        };
        if let EntryBody::Accepted(accepted) = &entry.body {
            let is_global =
                matches!(accepted.principal, Principal::Daemon(_)) && accepted.context.is_default();
            let info = (accepted.context.clone(), is_global);
            if self.op_contexts.len() >= MAX_OP_CONTEXT_CACHE {
                self.op_contexts.clear();
            }
            let visible = info.1 || &info.0 == target_ctx;
            self.op_contexts.insert(entry.operation, info);
            return visible;
        }
        if let Some((ctx, is_global)) = self.op_contexts.get(&entry.operation) {
            return *is_global || ctx == target_ctx;
        }
        if entry.operation == self.daemon.info().lifetime {
            return true;
        }
        let Ok(Some(read)) = self.daemon.operation(entry.operation).await else {
            return false;
        };
        let is_global = matches!(read.record.principal, Principal::Daemon(_))
            && read.record.context.is_default();
        let looked = (read.record.context, is_global);
        if self.op_contexts.len() >= MAX_OP_CONTEXT_CACHE {
            self.op_contexts.clear();
        }
        let visible = looked.1 || &looked.0 == target_ctx;
        self.op_contexts.insert(entry.operation, looked);
        visible
    }

    /// Incrementally extends the subscriber's unread-lag tally from `lag_scanned_seq` to the
    /// feed's newest entries and reports whether `ready` plus pending feed backlog now exceeds
    /// the frame bucket or `max_lag_bytes` cap (F27).
    async fn exceeds_lag_cap(&mut self) -> bool {
        self.changes.borrow_and_update();
        let subject = self.subject;
        let keep = |c: &Committed| match subject {
            Subject::All => true,
            Subject::Operation(id) => c.entry.operation == id,
        };
        let scan_from = self.lag_scanned_seq.max(self.position);
        let limit = if self.config.max_lag_bytes > 0 {
            self.config.bucket
        } else {
            1
        };
        match self.daemon.feed().after(scan_from, limit, keep) {
            Follow::Behind => true,
            Follow::Entries { entries, pending } => {
                if self
                    .ready
                    .len()
                    .saturating_add(self.lag_pending_frames)
                    .saturating_add(pending)
                    > self.config.bucket
                {
                    return true;
                }
                if self.config.max_lag_bytes == 0 {
                    return false;
                }
                for committed in entries {
                    self.lag_scanned_seq = committed.cursor.seq;
                    self.lag_pending_frames = self.lag_pending_frames.saturating_add(1);
                    if matches!(subject, Subject::All)
                        && !self.visible_in_context(&committed.entry).await
                    {
                        continue;
                    }
                    if let Ok(frame) = self.frames.frame(committed.cursor, &committed.entry) {
                        self.lag_pending_bytes = self.lag_pending_bytes.saturating_add(frame.len());
                        if self.ready_bytes.saturating_add(self.lag_pending_bytes)
                            > self.config.max_lag_bytes
                        {
                            return true;
                        }
                    }
                }
                self.ready_bytes.saturating_add(self.lag_pending_bytes) > self.config.max_lag_bytes
            }
        }
    }

    fn reset_lag_scan(&mut self) {
        self.lag_scanned_seq = self.position;
        self.lag_pending_bytes = 0;
        self.lag_pending_frames = 0;
    }

    /// The next frame for the connection, or none once the daemon has stopped.
    async fn next(&mut self) -> Option<Bytes> {
        loop {
            if self.pending_resnapshot
                && let Some((seq, frame)) = self.ready.pop_front()
            {
                self.pending_resnapshot = false;
                self.ready_bytes = self.ready_bytes.saturating_sub(frame.len());
                self.guard.acknowledge(seq.get());
                return Some(frame);
            }
            if self.replay_remaining > 0
                && let Some((seq, frame)) = self.ready.pop_front()
            {
                self.replay_remaining -= 1;
                self.ready_bytes = self.ready_bytes.saturating_sub(frame.len());
                self.guard.acknowledge(seq.get());
                return Some(frame);
            }
            if !self.ready.is_empty() {
                if self.changes.has_changed().unwrap_or(false) && self.exceeds_lag_cap().await {
                    self.resnapshot().await;
                    continue;
                }
                if let Some((seq, frame)) = self.ready.pop_front() {
                    self.ready_bytes = self.ready_bytes.saturating_sub(frame.len());
                    self.guard.acknowledge(seq.get());
                    return Some(frame);
                }
            }
            if self.daemon.feed().is_closed() {
                return None;
            }
            self.reset_lag_scan();
            // Seen before the read, so a step that publishes after it wakes the wait below.
            self.changes.borrow_and_update();
            let subject = self.subject;
            let keep = |c: &Committed| match subject {
                Subject::All => true,
                Subject::Operation(id) => c.entry.operation == id,
            };
            let limit = if self.config.max_lag_bytes > 0 {
                self.config.bucket
            } else {
                BATCH
            };
            match self.daemon.feed().after(self.position, limit, keep) {
                Follow::Entries { pending, .. } if pending > self.config.bucket => {
                    self.resnapshot().await;
                }
                Follow::Behind => self.resnapshot().await,
                Follow::Entries { entries, .. } if !entries.is_empty() => {
                    let mut over_bytes = false;
                    let mut pending_bytes = self.ready_bytes;
                    let mut batch: Vec<(Seq, Bytes)> = Vec::new();
                    let mut batch_position = self.position;
                    let mut tail_seq = self.position;
                    let mut tail_bytes = 0usize;
                    let mut tail_frames = 0usize;
                    for committed in entries {
                        let in_batch = batch.len() < BATCH;
                        if matches!(subject, Subject::All)
                            && !self.visible_in_context(&committed.entry).await
                        {
                            if in_batch {
                                batch_position = committed.cursor.seq;
                                self.guard.acknowledge(committed.cursor.seq.get());
                            } else {
                                tail_seq = committed.cursor.seq;
                                tail_frames = tail_frames.saturating_add(1);
                            }
                            continue;
                        }
                        match self.frames.frame(committed.cursor, &committed.entry) {
                            Ok(frame) => {
                                pending_bytes = pending_bytes.saturating_add(frame.len());
                                if self.config.max_lag_bytes > 0
                                    && pending_bytes > self.config.max_lag_bytes
                                {
                                    over_bytes = true;
                                    break;
                                }
                                if in_batch {
                                    batch_position = committed.cursor.seq;
                                    batch.push((committed.cursor.seq, frame));
                                } else {
                                    tail_seq = committed.cursor.seq;
                                    tail_bytes = tail_bytes.saturating_add(frame.len());
                                    tail_frames = tail_frames.saturating_add(1);
                                }
                            }
                            Err(error) => {
                                if in_batch {
                                    let frame = Bytes::from(comment_frame(&format!(
                                        "the entry at {} did not encode: {error}",
                                        committed.cursor
                                    )));
                                    batch_position = committed.cursor.seq;
                                    batch.push((committed.cursor.seq, frame));
                                    break;
                                }
                            }
                        }
                    }
                    if over_bytes {
                        self.resnapshot().await;
                    } else {
                        self.position = batch_position;
                        self.lag_scanned_seq = tail_seq.max(batch_position);
                        self.lag_pending_bytes = tail_bytes;
                        self.lag_pending_frames = tail_frames;
                        for (seq, frame) in batch {
                            self.ready_bytes = self.ready_bytes.saturating_add(frame.len());
                            self.ready.push_back((seq, frame));
                        }
                    }
                }
                Follow::Entries { .. } => {
                    match tokio::time::timeout(self.config.keep_alive, self.changes.changed()).await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => return None,
                        Err(_) => return Some(Bytes::from_static(b": keep-alive\n\n")),
                    }
                }
            }
        }
    }

    /// Replaces what the subscriber missed with one resnapshot frame at the newest cursor,
    /// and continues from there.
    async fn resnapshot(&mut self) {
        let at = now(&self.daemon).await;
        self.position = at.seq;
        let frame = resnapshot_frame(&at, &self.view)
            .map(Bytes::from)
            .unwrap_or_else(|e| Bytes::from(comment_frame(&e.to_string())));
        self.ready.clear();
        self.ready_bytes = frame.len();
        self.replay_remaining = 0;
        self.pending_resnapshot = true;
        self.reset_lag_scan();
        self.ready.push_back((at.seq, frame));
    }
}

/// The log's newest cursor: the feed's, or the kernel's before the feed has published.
pub(crate) async fn now(daemon: &Daemon) -> Cursor {
    if let Some(newest) = daemon.feed().newest() {
        return newest;
    }
    kernel_cursor(daemon).await.unwrap_or(Cursor {
        authority: daemon.info().id,
        epoch: daemon.info().epoch,
        seq: Seq::ZERO,
    })
}

/// The cursor of the kernel's newest committed entry, which may be ahead of the feed until
/// the driver's next step.
async fn kernel_cursor(daemon: &Daemon) -> Option<Cursor> {
    daemon
        .view(ViewRequest {
            view: "generations".into(),
            operation: None,
            budget: Budget {
                rows: Some(1),
                bytes: None,
            },
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .ok()
        .map(|page| page.cursor)
}

/// Where a stream from `after` starts: after it when the log can continue from it, or at
/// the newest cursor behind a resnapshot frame.
pub(crate) async fn start(daemon: &Daemon, after: Option<Cursor>, view: &str) -> Start {
    let info = daemon.info();
    let continues = match after {
        None => None,
        Some(c) if c.authority != info.id || c.epoch != info.epoch => Some(false),
        Some(c) => {
            let newest = daemon.feed().newest().map_or(Seq::ZERO, |n| n.seq);
            if c.seq <= newest {
                Some(true)
            } else {
                // Ahead of the feed, but perhaps not of the kernel, whose newest entries
                // publish at the driver's next step.
                Some(kernel_cursor(daemon).await.is_some_and(|k| c.seq <= k.seq))
            }
        }
    };
    match (after, continues) {
        (Some(c), Some(true)) => Start {
            position: c.seq,
            first: Vec::new(),
            is_resnapshot: false,
        },
        (_, Some(false)) => {
            let at = now(daemon).await;
            let frame = resnapshot_frame(&at, view)
                .map(Bytes::from)
                .unwrap_or_else(|e| Bytes::from(comment_frame(&e.to_string())));
            Start {
                position: at.seq,
                first: vec![(at.seq, frame)],
                is_resnapshot: true,
            }
        }
        _ => Start {
            position: daemon.feed().newest().map_or(Seq::ZERO, |n| n.seq),
            first: Vec::new(),
            is_resnapshot: false,
        },
    }
}

/// An Operation's stream start: its journal after `after`, then everything published since.
/// The feed's newest cursor is read before the journal, so no entry falls between them.
pub(crate) async fn start_operation(
    daemon: &Daemon,
    frames: &Frames,
    id: OperationId,
    context: &ContextId,
    after: Option<Cursor>,
) -> Result<Start, Refusal> {
    let published = daemon.feed().newest().map_or(Seq::ZERO, |n| n.seq);
    let read = match daemon.operation(id).await {
        Ok(Some(read)) => read,
        Ok(None) => {
            return Err(Refusal::new(
                Code::Failed,
                kernel_reason::SW_OPERATION_UNKNOWN,
                format!("no Operation {id}"),
            ));
        }
        Err(error) => return Err(errors::refusal_of(&error)),
    };
    if !crate::context::operation_visible(&read.record, context) {
        return Err(Refusal::new(
            Code::Failed,
            kernel_reason::SW_OPERATION_UNKNOWN,
            format!("no Operation {id}"),
        ));
    }
    let begun = start(daemon, after, "operation").await;
    if !begun.first.is_empty() {
        return Ok(begun);
    }
    let from = after.map_or(Seq::ZERO, |c| c.seq);
    let info = daemon.info();
    let mut first = Vec::new();
    let mut last = from;
    for entry in read.journal.iter().filter(|e| e.seq > from) {
        let at = Cursor {
            authority: info.id,
            epoch: info.epoch,
            seq: entry.seq,
        };
        let frame = frames
            .frame(at, entry)
            .unwrap_or_else(|e| Bytes::from(comment_frame(&e.to_string())));
        first.push((entry.seq, frame));
        last = entry.seq;
    }
    Ok(Start {
        position: last.max(published).max(from),
        first,
        is_resnapshot: false,
    })
}

/// The body that follows `subject` from `start` until the client goes or the daemon stops.
#[allow(clippy::too_many_arguments)]
pub(crate) fn body(
    daemon: Daemon,
    frames: Arc<Frames>,
    registry: Arc<StreamRegistry>,
    config: StreamConfig,
    subject: Subject,
    context: Option<ContextId>,
    view: String,
    start: Start,
) -> Body {
    let changes = daemon.feed().changes();
    let operation = match subject {
        Subject::All => None,
        Subject::Operation(id) => Some(id),
    };
    let guard = registry.register(operation, daemon.now(), start.position.get(), false);
    let ready_bytes = start.first.iter().map(|(_, b)| b.len()).sum();
    let replay_remaining = if start.is_resnapshot {
        0
    } else {
        start.first.len()
    };
    let follower = Follower {
        daemon,
        frames,
        config,
        subject,
        context,
        view,
        position: start.position,
        ready: start.first.into(),
        ready_bytes,
        replay_remaining,
        pending_resnapshot: start.is_resnapshot,
        lag_scanned_seq: start.position,
        lag_pending_bytes: 0,
        lag_pending_frames: 0,
        changes,
        op_contexts: HashMap::new(),
        guard,
    };
    Body::from_stream(futures_util::stream::unfold(
        follower,
        |mut follower| async move {
            let frame = follower.next().await?;
            Some((Ok::<_, Infallible>(frame), follower))
        },
    ))
}

pub(crate) use crate::stream_remote::remote_body;

#[cfg(test)]
mod tests {
    use super::*;
    use sw_kernel::{DaemonId, Epoch};

    #[test]
    fn a_frame_is_one_event_and_a_comment_one_line() {
        let at = Cursor {
            authority: DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
            epoch: Epoch::new(3),
            seq: Seq::new(40),
        };
        let frame = String::from_utf8(resnapshot_frame(&at, "machines").unwrap()).unwrap();
        assert!(frame.starts_with(&format!("id: {at}\nevent: resnapshot\ndata: {{")));
        assert!(frame.ends_with("}\n\n"));
        assert!(frame.contains(r#""view":"machines","budget":{"bytes":16384}"#));
        assert_eq!(comment_frame("a\r\nb\rc\nd"), b": a b c d\n\n");
    }

    #[test]
    fn entry_frame_matches_manual_sse_encoding_byte_for_byte() {
        let at = Cursor {
            authority: DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
            epoch: Epoch::new(3),
            seq: Seq::new(40),
        };
        let entry = Entry {
            seq: Seq::new(40),
            operation: OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 9),
            at: jiff::Timestamp::UNIX_EPOCH,
            body: EntryBody::Published(sw_kernel::Published {
                views: vec!["machines".into()],
            }),
        };
        let frame = entry_frame(&at, &entry).expect("entry encodes");
        let expected = format!(
            "id: {at}\nevent: {}\ndata: {}\n\n",
            entry.kind().as_str(),
            serde_json::to_string(&entry).expect("entry json"),
        );
        assert_eq!(frame, expected.as_bytes());
    }

    #[tokio::test]
    async fn sse_suppresses_unknown_operation_entries_and_never_caches_them_as_global() {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(sw_compute::ManualClock::new(
            "2026-11-28T01:00:00Z".parse().expect("ts"),
        ));
        let comp = sw_core::Composer::new().compose(1).expect("compose");
        let started = sw_core::driver::open(
            &comp,
            sw_core::driver::Open {
                path: &dir.path().join("store.db"),
                policy: sw_kernel::policy::Policy {
                    layers: vec![sw_kernel::policy::Layer::shipped("test").expect("layer")],
                    ceilings: std::collections::BTreeMap::new(),
                    saved: sw_kernel::policy::Saved::new("test", Vec::new()).expect("saved"),
                    evaluator: sw_digest::digest("{}").expect("digest"),
                },
                kernel: sw_kernel::KernelConfig::default(),
                ids: Box::new(sw_kernel::RngIds::seeded(7)),
                clock,
                runtime: tokio::runtime::Handle::current(),
                driver: sw_core::DriverConfig::default(),
            },
        )
        .expect("open");

        let registry = Arc::new(StreamRegistry::default());
        let changes = started.daemon.feed().changes();
        let guard = registry.register(None, started.daemon.now(), 0, false);
        let personal: ContextId = "personal".parse().expect("ctx");
        let mut follower = Follower {
            daemon: started.daemon.clone(),
            frames: Arc::new(Frames::new()),
            config: StreamConfig::default(),
            subject: Subject::All,
            context: Some(personal),
            view: "machines".into(),
            position: Seq::ZERO,
            ready: VecDeque::new(),
            ready_bytes: 0,
            replay_remaining: 0,
            pending_resnapshot: false,
            lag_scanned_seq: Seq::ZERO,
            lag_pending_bytes: 0,
            lag_pending_frames: 0,
            changes,
            op_contexts: HashMap::new(),
            guard,
        };

        // An entry whose OperationId does not exist in the daemon MUST be suppressed and MUST NOT
        // be cached as global.
        let missing_op = OperationId::from_parts("2026-11-28T01:00:00Z".parse().expect("ts"), 9999);
        let synthetic = Entry {
            seq: Seq::new(42),
            operation: missing_op,
            at: "2026-11-28T01:00:00Z".parse().expect("ts"),
            body: EntryBody::Published(sw_kernel::Published {
                views: vec!["machines".into()],
            }),
        };
        assert!(
            !follower.visible_in_context(&synthetic).await,
            "unknown operation entry must be suppressed for non-default context"
        );
        assert!(
            !follower.op_contexts.contains_key(&missing_op),
            "unknown operation must never be cached as global"
        );

        // Daemon lifetime sentinel stays visible.
        let lifetime_entry = Entry {
            seq: Seq::new(43),
            operation: started.daemon.info().lifetime,
            at: "2026-11-28T01:00:00Z".parse().expect("ts"),
            body: EntryBody::Published(sw_kernel::Published {
                views: vec!["daemon".into()],
            }),
        };
        assert!(follower.visible_in_context(&lifetime_entry).await);

        started.daemon.stop();
    }
}
