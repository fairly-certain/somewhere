//! Remote replicated Operation SSE stream body, separated from `stream.rs` so each module
//! stays within the workspace file-size limit.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use sw_core::Daemon;
use sw_kernel::{ContextId, Cursor, OperationId, Principal, Seq};

use crate::stream::{Frames, StreamConfig, comment_frame};
use crate::stream_metrics::StreamRegistry;

/// How often a remote Operation's stream reads its replica again.
const REMOTE_POLL: Duration = Duration::from_millis(250);

/// The stream of an Operation another daemon owns and this daemon carried there: its
/// replicated journal after `after`, each entry framed at its owner's cursor, read again from
/// the replica as the owner's entries arrive, until the client goes or the daemon stops.
#[allow(clippy::too_many_arguments)]
pub(crate) fn remote_body(
    daemon: Daemon,
    frames: Arc<Frames>,
    registry: Arc<StreamRegistry>,
    config: StreamConfig,
    id: OperationId,
    owner: sw_kernel::DaemonId,
    context: ContextId,
    after: Option<Cursor>,
) -> Body {
    let from = after
        .filter(|c| c.authority == owner)
        .map_or(Seq::ZERO, |c| c.seq);
    let idle_since = daemon.now();
    let guard = registry.register(Some(id), idle_since, from.get(), true);
    let mut changes = daemon.feed().changes();
    changes.borrow_and_update();
    let remote_changes = daemon.remote_changes();
    let state = (
        daemon,
        frames,
        from,
        VecDeque::<(Seq, Bytes)>::new(),
        idle_since,
        Duration::ZERO,
        changes,
        remote_changes,
        guard,
        context,
    );
    Body::from_stream(futures_util::stream::unfold(
        state,
        move |(
            daemon,
            frames,
            mut from,
            mut ready,
            mut idle_since,
            mut waited,
            mut changes,
            mut remote_changes,
            guard,
            context,
        )| async move {
            loop {
                if let Some((seq, frame)) = ready.pop_front() {
                    guard.acknowledge(seq.get());
                    return Some((
                        Ok::<_, Infallible>(frame),
                        (
                            daemon,
                            frames,
                            from,
                            ready,
                            idle_since,
                            waited,
                            changes,
                            remote_changes,
                            guard,
                            context,
                        ),
                    ));
                }
                if daemon.feed().is_closed() {
                    return None;
                }
                if let Some(sw_core::Remote::Replicated {
                    authority,
                    epoch,
                    read,
                }) = daemon.remote(id).await
                {
                    let visible = (matches!(read.record.principal, Principal::Daemon(_))
                        && read.record.context.is_default())
                        || read.record.context == context;
                    if !visible {
                        return None;
                    }
                    let after = from;
                    for entry in read.journal.iter().filter(|e| e.seq > after) {
                        let at = Cursor {
                            authority,
                            epoch,
                            seq: entry.seq,
                        };
                        let frame = frames
                            .frame(at, entry)
                            .unwrap_or_else(|e| Bytes::from(comment_frame(&e.to_string())));
                        ready.push_back((entry.seq, frame));
                        from = entry.seq;
                    }
                }
                if !ready.is_empty() {
                    idle_since = daemon.now();
                    waited = Duration::ZERO;
                    continue;
                }
                let idle = Duration::try_from(daemon.now().duration_since(idle_since))
                    .unwrap_or_default()
                    .max(waited);
                if idle >= config.keep_alive {
                    idle_since = daemon.now();
                    waited = Duration::ZERO;
                    return Some((
                        Ok(Bytes::from_static(b": keep-alive\n\n")),
                        (
                            daemon,
                            frames,
                            from,
                            ready,
                            idle_since,
                            waited,
                            changes,
                            remote_changes,
                            guard,
                            context,
                        ),
                    ));
                }
                let closed = async { while changes.changed().await.is_ok() {} };
                let wake = async {
                    tokio::select! {
                        () = closed => false,
                        Ok(()) = async {
                            match &mut remote_changes {
                                Some(updates) => updates.changed().await,
                                None => std::future::pending().await,
                            }
                        } => true,
                    }
                };
                match tokio::time::timeout(REMOTE_POLL, wake).await {
                    Ok(false) => return None,
                    Ok(true) => {}
                    Err(_) => waited = waited.saturating_add(REMOTE_POLL),
                }
            }
        },
    ))
}
