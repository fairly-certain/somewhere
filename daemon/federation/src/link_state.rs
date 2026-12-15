//! Peer link state machine (`Answer` and `Link`) for `daemon/federation/src/links.rs`.

use std::time::Duration;

use jiff::{SignedDuration, Timestamp};

/// The greeting schedule, the heartbeat's: every 15 s with up to 5 s of jitter.
pub(crate) const INTERVAL: Duration = Duration::from_secs(15);
/// Maximum idle interval between exchanges when a peer's heartbeat is fresh: keeps
/// heartbeats well below `Health::STALE` (45 s) and detects partitions/revocations under 30 s.
pub(crate) const IDLE_MAX: Duration = Duration::from_secs(25);
pub(crate) const STALE_MARGIN_SECS: i64 = 38;
pub(crate) const IDLE_JITTER_MS: u64 = 2_500;
/// The backoff while greetings fail: 1 s, doubling, at most 120 s.
pub(crate) const BACKOFF_FIRST: Duration = Duration::from_secs(1);
pub(crate) const BACKOFF_CAP: Duration = Duration::from_secs(120);
/// Coyote-time grace window: a previously answered peer remains `reachable = true` across a
/// single transient failure for up to 10 s before flipping `false` on a second failure or
/// once this window elapses.
pub(crate) const REACHABLE_GRACE: SignedDuration = SignedDuration::from_secs(10);

/// Prompt catch-up reschedule interval while an authority exchange is actively draining a
/// backlog or staging a bounded snapshot.
pub(crate) const CATCHUP_PAUSE: Duration = Duration::from_millis(100);

/// Progress state of an authority's catalogue replication.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SyncState {
    #[default]
    Current,
    CatchingUp {
        through: u64,
        last: u64,
    },
    Snapshotting {
        offset: u64,
        total: u64,
    },
}

impl SyncState {
    pub fn is_active(&self) -> bool {
        !matches!(self, SyncState::Current)
    }

    pub fn label(&self) -> &'static str {
        match self {
            SyncState::Current => "current",
            SyncState::CatchingUp { .. } => "catching_up",
            SyncState::Snapshotting { .. } => "snapshotting",
        }
    }
}

pub(crate) type StatusTag = (
    bool,
    bool,
    bool,
    Option<(Option<String>, String)>,
    SyncState,
);

pub(crate) fn status_tag(link: &Link, sync: &SyncState) -> StatusTag {
    let failure = link
        .failure()
        .map(|(reason, err)| (reason.map(str::to_owned), err.to_owned()));
    (
        matches!(link, Link::Answered(_)),
        matches!(
            link,
            Link::Failing {
                failures: 1,
                last: Some(_),
                ..
            }
        ),
        matches!(link, Link::Revoked { .. }),
        failure,
        sync.clone(),
    )
}

/// What a greeting that answered read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub at: Timestamp,
    pub epoch: u64,
    pub build: String,
    /// The contract range a hello claimed; a replication page names none.
    pub api: Option<(i64, i64)>,
    pub heartbeat_at: Option<Timestamp>,
    pub meta: crate::wire::PeerHelloMeta,
}

/// Where a peer's link stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    Unheard,
    Answered(Answer),
    Failing {
        since: Timestamp,
        failures: u32,
        reason: Option<String>,
        error: String,
        last: Option<Answer>,
    },
    Revoked {
        at: Timestamp,
        last: Option<Answer>,
    },
}

impl Link {
    /// The link after a greeting answered.
    pub fn answered(self, answer: Answer) -> Link {
        match self {
            Link::Revoked { at, .. } => Link::Revoked {
                at,
                last: Some(answer),
            },
            _ => Link::Answered(answer),
        }
    }

    /// The link after a greeting failed at `now`.
    pub fn failed(self, now: Timestamp, error: String) -> Link {
        self.failed_with_reason(now, None, error)
    }

    /// The link after an exchange failed at `now` with a structured reason code.
    pub fn failed_with_reason(self, now: Timestamp, reason: Option<String>, error: String) -> Link {
        match self {
            Link::Unheard => Link::Failing {
                since: now,
                failures: 1,
                reason,
                error,
                last: None,
            },
            Link::Answered(last) => Link::Failing {
                since: now,
                failures: 1,
                reason,
                error,
                last: Some(last),
            },
            Link::Failing {
                since,
                failures,
                last,
                ..
            } => Link::Failing {
                since,
                failures: failures.saturating_add(1),
                reason,
                error,
                last,
            },
            revoked @ Link::Revoked { .. } => revoked,
        }
    }

    /// Structured failure `(reason, message)` when the link is failing.
    pub fn failure(&self) -> Option<(Option<&str>, &str)> {
        match self {
            Link::Failing { reason, error, .. } => Some((reason.as_deref(), error.as_str())),
            _ => None,
        }
    }

    /// The link once a person revoked the peer at `at`.
    pub fn revoked(self, at: Timestamp) -> Link {
        let last = self.last().cloned();
        Link::Revoked { at, last }
    }

    /// The newest answer the link kept.
    pub fn last(&self) -> Option<&Answer> {
        match self {
            Link::Unheard => None,
            Link::Answered(answer) => Some(answer),
            Link::Failing { last, .. } | Link::Revoked { last, .. } => last.as_ref(),
        }
    }

    /// Whether the peer counts as reachable at `now`: either its last exchange answered, or it
    /// is within the coyote-time grace window ([`REACHABLE_GRACE`]) after a single transient
    /// failure from a previously answered state.
    #[must_use]
    pub fn is_reachable(&self, now: Timestamp) -> bool {
        match self {
            Link::Answered(_) => true,
            Link::Failing {
                since,
                failures: 1,
                last: Some(_),
                ..
            } => now.duration_since(*since) < REACHABLE_GRACE,
            Link::Unheard | Link::Failing { .. } | Link::Revoked { .. } => false,
        }
    }

    /// When an active coyote-time grace window expires, if `self` is in grace at `now`.
    #[must_use]
    pub(crate) fn grace_until(&self, now: Timestamp) -> Option<Timestamp> {
        match self {
            Link::Failing {
                since,
                failures: 1,
                last: Some(_),
                ..
            } if now.duration_since(*since) < REACHABLE_GRACE => {
                since.checked_add(REACHABLE_GRACE).ok()
            }
            _ => None,
        }
    }

    /// When to greet again after this state: on the schedule, sooner while failing.
    pub fn pause(&self, jitter: Duration) -> Option<Duration> {
        match self {
            Link::Unheard => Some(Duration::ZERO),
            Link::Answered(_) => Some(INTERVAL + jitter),
            Link::Failing { failures, .. } => {
                let doubled =
                    BACKOFF_FIRST.saturating_mul(1u32 << (failures.saturating_sub(1)).min(8));
                Some(doubled.min(BACKOFF_CAP))
            }
            Link::Revoked { .. } => None,
        }
    }

    /// Heartbeat-age-aware pause from `now`: spaces out idle exchanges up to [`IDLE_MAX`]
    /// while refreshing before the peer's heartbeat approaches `Health::STALE` (45 s).
    pub fn pause_at(&self, now: Timestamp, jitter: Duration) -> Option<Duration> {
        match self {
            Link::Answered(answer) => {
                let base = match answer.heartbeat_at {
                    Some(hb) => {
                        let age = now.duration_since(hb).as_secs().max(0);
                        let target = (STALE_MARGIN_SECS - age)
                            .clamp(INTERVAL.as_secs() as i64, IDLE_MAX.as_secs() as i64);
                        Duration::from_secs(target as u64)
                    }
                    None => INTERVAL,
                };
                Some(base + jitter.min(Duration::from_millis(IDLE_JITTER_MS)))
            }
            _ => self.pause(jitter),
        }
    }
}
