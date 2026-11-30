//! The journal feed: every entry the kernel commits this epoch, in order, for the event
//! streams (rust-r2.md, "forge-transport", event streams). The driver hands each step's
//! published entries to the feed after the step, so a follower never reads the kernel. The
//! feed keeps the newest [`Feed::CAPACITY`] and wakes every follower through a watch
//! channel of the newest cursor.
//!
//! A follower reads the entries after its position. It is [`Follow::Behind`] when the feed
//! has let go of an entry after that position, or never held one: it then reads the View
//! again instead of the entries it missed.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use sw_kernel::{Cursor, Entry, Seq};
use tokio::sync::watch;

/// One committed entry and its cursor.
#[derive(Debug, Clone, PartialEq)]
pub struct Committed {
    pub cursor: Cursor,
    pub entry: Entry,
}

/// What a follower at a position reads.
#[derive(Debug, Clone, PartialEq)]
pub enum Follow {
    /// The entries after the position, oldest first, up to the limit asked for, and how many
    /// entries after the position the feed holds in all.
    Entries {
        entries: Vec<Arc<Committed>>,
        pending: usize,
    },
    /// The feed no longer holds, or never held, an entry after the position.
    Behind,
}

#[derive(Debug)]
struct Ring {
    entries: VecDeque<Arc<Committed>>,
    /// Every entry at or before this sequence is outside the feed: before its first entry,
    /// or let go since.
    floor: Option<Seq>,
}

/// The newest committed entries, shared by every follower.
#[derive(Debug)]
pub struct Feed {
    capacity: usize,
    ring: Mutex<Ring>,
    newest: watch::Sender<Option<Cursor>>,
    closed: AtomicBool,
}

impl Feed {
    /// How many entries the feed keeps: as many as one follower may leave unread.
    pub const CAPACITY: usize = 512;

    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            ring: Mutex::new(Ring {
                entries: VecDeque::new(),
                floor: None,
            }),
            newest: watch::Sender::new(None),
            closed: AtomicBool::new(false),
        }
    }

    fn ring(&self) -> std::sync::MutexGuard<'_, Ring> {
        self.ring.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes one step's committed entries, in commit order, and wakes the followers.
    pub(crate) fn publish(&self, published: Vec<(Cursor, Entry)>) {
        let Some(newest) = published.last().map(|(cursor, _)| *cursor) else {
            return;
        };
        {
            let mut ring = self.ring();
            for (cursor, entry) in published {
                if ring.floor.is_none() {
                    ring.floor = Some(Seq::new(cursor.seq.get().saturating_sub(1)));
                }
                if ring.entries.len() == self.capacity
                    && let Some(oldest) = ring.entries.pop_front()
                {
                    ring.floor = Some(oldest.cursor.seq);
                }
                ring.entries
                    .push_back(Arc::new(Committed { cursor, entry }));
            }
        }
        self.newest.send_replace(Some(newest));
    }

    /// The newest published cursor, or none before the first.
    pub fn newest(&self) -> Option<Cursor> {
        *self.newest.borrow()
    }

    /// Up to `limit` entries after `after` that `keep` passes, and how many such entries the
    /// feed holds, or [`Follow::Behind`] when it has let go of one after `after`.
    pub fn after(&self, after: Seq, limit: usize, keep: impl Fn(&Committed) -> bool) -> Follow {
        let ring = self.ring();
        if ring.floor.is_some_and(|floor| after < floor) {
            return Follow::Behind;
        }
        let start = ring.entries.partition_point(|p| p.cursor.seq <= after);
        let mut entries = Vec::new();
        let mut pending = 0;
        for published in ring.entries.range(start..) {
            if keep(published) {
                pending += 1;
                if entries.len() < limit {
                    entries.push(published.clone());
                }
            }
        }
        Follow::Entries { entries, pending }
    }

    /// Ends the feed when the driver stops, waking every follower so its stream ends and
    /// the server can finish.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.newest.send_modify(|_| {});
    }

    /// Whether the driver has stopped, so nothing more will publish.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// A receiver that wakes whenever a step publishes, and once when the feed closes.
    pub fn changes(&self) -> watch::Receiver<Option<Cursor>> {
        self.newest.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_kernel::{Body, DaemonId, Epoch, Note, OperationId, Principal};

    fn published(seq: u64) -> (Cursor, Entry) {
        let at = jiff::Timestamp::UNIX_EPOCH;
        let authority = DaemonId::from_parts(at, 1);
        let cursor = Cursor {
            authority,
            epoch: Epoch::FIRST,
            seq: Seq::new(seq),
        };
        let entry = Entry {
            seq: Seq::new(seq),
            operation: OperationId::from_parts(at, 2),
            at,
            body: Body::Note(Note {
                by: Principal::Daemon(authority),
                text: format!("entry {seq}"),
                key: None,
                revision: None,
            }),
        };
        (cursor, entry)
    }

    fn seqs(follow: &Follow) -> Vec<u64> {
        match follow {
            Follow::Entries { entries, .. } => entries.iter().map(|p| p.cursor.seq.get()).collect(),
            Follow::Behind => Vec::new(),
        }
    }

    #[test]
    fn a_follower_reads_after_its_position_until_the_feed_lets_go() {
        let feed = Feed::new(4);
        assert_eq!(feed.newest(), None);
        feed.publish((5..=7).map(published).collect());
        assert_eq!(feed.newest().map(|c| c.seq.get()), Some(7));
        // Nothing before the first entry was ever held.
        assert_eq!(feed.after(Seq::new(3), 10, |_| true), Follow::Behind);
        assert_eq!(seqs(&feed.after(Seq::new(4), 10, |_| true)), vec![5, 6, 7]);
        assert_eq!(seqs(&feed.after(Seq::new(6), 10, |_| true)), vec![7]);
        assert_eq!(
            seqs(&feed.after(Seq::new(7), 10, |_| true)),
            Vec::<u64>::new()
        );
        // A limit keeps the count of what is pending.
        let Follow::Entries { entries, pending } = feed.after(Seq::new(4), 2, |_| true) else {
            panic!("behind");
        };
        assert_eq!((entries.len(), pending), (2, 3));
        // Past the capacity the oldest go, and a follower before them is behind.
        let changes = feed.changes();
        feed.publish((8..=10).map(published).collect());
        assert!(changes.has_changed().unwrap());
        assert_eq!(feed.after(Seq::new(5), 10, |_| true), Follow::Behind);
        assert_eq!(
            seqs(&feed.after(Seq::new(6), 10, |_| true)),
            vec![7, 8, 9, 10]
        );
        let odd = feed.after(Seq::new(6), 10, |p| p.cursor.seq.get() % 2 == 1);
        assert_eq!(seqs(&odd), vec![7, 9]);
    }
}
