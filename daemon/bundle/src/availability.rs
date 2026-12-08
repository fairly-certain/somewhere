//! Shared identity- and epoch-fenced availability state for Bundle Protocol 2 sessions
//! (`RoleSession` and compute provider `Session`).
//!
//! Keeps one transport-agnostic liveness state machine across bundle surfaces:
//! - Immediate fail-fast refusal when a bundle's last start failed (`Unavailable`), was
//!   explicitly stopped (`Stopped`), or the daemon is giving way (`GivingWay`).
//! - Epoch/generation fencing so a late failure from an older Generation (`v1`) can never
//!   clobber a newer `Serving` process (`v2`).
//! - Pre-subscription waiter bounding (`MAX_LINK_WAITERS`) so cold-start bursts never
//!   produce unbounded `watch` broadcast storms into semaphore contention.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use jiff::Timestamp;
use sw_kernel_types::Reason;
use tokio::sync::watch;

/// Maximum number of callers allowed to wait for a bundle process to attach before excess
/// callers are immediately refused as busy (Performance Gate P2).
pub const MAX_LINK_WAITERS: usize = 64;

/// Transport-agnostic runtime availability of a bundle session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleAvailability {
    /// No process serves now, and the session is eligible to wake on the next call.
    Idle,
    /// A single wake owner has a start Operation in flight for this session.
    Starting { operation: Option<String> },
    /// A process serves at `epoch` for `generation`.
    Serving { epoch: u64, generation: String },
    /// The last start failed or hit its restart limit; calls refuse immediately with the
    /// underlying `reason` and `detail` without waiting or re-waking.
    Unavailable {
        reason: Reason,
        detail: Arc<str>,
        generation: Option<String>,
        since: Timestamp,
    },
    /// Explicitly stopped by an operator; calls refuse immediately and do not auto-wake.
    Stopped,
    /// The daemon is giving way and starts no process again.
    GivingWay,
}

impl BundleAvailability {
    /// Whether a waiting call is allowed to trigger an idle wake in this state.
    pub fn can_wake(&self) -> bool {
        matches!(self, Self::Idle)
    }

    /// Returns an immediate refusal explanation if no process will serve this call.
    pub fn immediate_refusal(&self, bundle: &str) -> Option<String> {
        match self {
            Self::Unavailable { reason, detail, .. } => Some(format!(
                "the {bundle} bundle did not start ({reason}): {detail}"
            )),
            Self::Stopped => Some(format!("the {bundle} bundle is stopped")),
            Self::GivingWay => Some(format!(
                "the daemon is giving way and starts no process of the {bundle} bundle again"
            )),
            Self::Idle | Self::Starting { .. } | Self::Serving { .. } => None,
        }
    }
}

/// Why waiting for a serving link failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkFailure {
    /// The session is `Unavailable`, `Stopped`, or `GivingWay`.
    Refused(String),
    /// Too many callers are already waiting for a process to attach.
    Busy { waiting: usize },
    /// Timed out waiting for a process to attach.
    TimedOut,
}

/// RAII guard decrementing the pre-attach waiter count on drop (including cancellation).
pub(crate) struct WaiterGuard<'a>(&'a AtomicUsize);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Cheaply cloneable, transport-agnostic handle to a bundle session's availability state.
/// Shared identically by compute provider [`crate::Session`] and role [`crate::RoleSession`].
#[derive(Clone)]
pub struct AvailabilityHandle(Arc<AvailabilityCell>);

impl std::fmt::Debug for AvailabilityHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AvailabilityHandle")
            .field("state", &self.0.state())
            .field("waiters", &self.0.waiting_count())
            .finish()
    }
}

impl AvailabilityHandle {
    pub fn state(&self) -> BundleAvailability {
        self.0.state()
    }

    pub fn waiting_count(&self) -> usize {
        self.0.waiting_count()
    }

    pub fn try_begin_start(&self, operation: Option<String>) -> bool {
        self.0.try_begin_start(operation)
    }

    /// Clears `Starting` back to `Idle` ONLY if `expected_op` is still the current start owner.
    pub fn try_clear_starting(&self, expected_op: &str) -> bool {
        self.0.try_clear_starting(expected_op)
    }

    /// Marks the session `Unavailable` ONLY if `expected_op` is still the current `Starting` owner.
    pub fn mark_unavailable_if_owner(
        &self,
        expected_op: &str,
        reason: Reason,
        detail: impl Into<Arc<str>>,
        generation: Option<String>,
        since: Timestamp,
    ) -> bool {
        self.0
            .mark_unavailable_if_owner(expected_op, reason, detail, generation, since)
    }

    pub fn mark_unavailable(
        &self,
        reason: Reason,
        detail: impl Into<Arc<str>>,
        generation: Option<String>,
        since: Timestamp,
        fenced_epoch: Option<u64>,
    ) -> bool {
        self.0
            .mark_unavailable(reason, detail, generation, since, fenced_epoch)
    }

    pub fn mark_stopped(&self) {
        self.0.mark_stopped();
    }

    pub fn mark_giving_way(&self) {
        self.0.mark_giving_way();
    }

    pub fn mark_idle(&self) {
        self.0.mark_idle();
    }
}

/// Synchronized availability channel + bounded pre-attach waiter counter.
pub(crate) struct AvailabilityCell {
    tx: watch::Sender<BundleAvailability>,
    waiters: AtomicUsize,
}

impl AvailabilityCell {
    pub(crate) fn handle(self: &Arc<Self>) -> AvailabilityHandle {
        AvailabilityHandle(Arc::clone(self))
    }
    pub(crate) fn new() -> Self {
        let (tx, _) = watch::channel(BundleAvailability::Idle);
        Self {
            tx,
            waiters: AtomicUsize::new(0),
        }
    }

    pub(crate) fn state(&self) -> BundleAvailability {
        self.tx.borrow().clone()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<BundleAvailability> {
        self.tx.subscribe()
    }

    pub(crate) fn waiting_count(&self) -> usize {
        self.waiters.load(Ordering::SeqCst)
    }

    /// Reserves a pre-attach waiter slot before subscribing to `watch` channels.
    pub(crate) fn acquire_waiter(&self) -> Result<WaiterGuard<'_>, usize> {
        let prev = self.waiters.fetch_add(1, Ordering::SeqCst);
        let guard = WaiterGuard(&self.waiters);
        if prev >= MAX_LINK_WAITERS {
            drop(guard);
            return Err(prev);
        }
        Ok(guard)
    }

    /// Atomically transitions `Idle` -> `Starting`, returning `true` only for the single
    /// wake owner.
    pub(crate) fn try_begin_start(&self, operation: Option<String>) -> bool {
        let mut claimed = false;
        self.tx.send_if_modified(|cur| {
            if matches!(cur, BundleAvailability::Idle) {
                *cur = BundleAvailability::Starting {
                    operation: operation.clone(),
                };
                claimed = true;
                true
            } else {
                false
            }
        });
        claimed
    }

    /// Marks the session `Serving` at `(epoch, generation)`, clearing any prior failure or
    /// `Starting` state and waking waiters.
    pub(crate) fn mark_serving(&self, epoch: u64, generation: String) {
        self.tx
            .send_replace(BundleAvailability::Serving { epoch, generation });
    }

    /// Transitions `Serving { epoch }` back to `Idle` when that exact epoch detaches.
    /// Never overwrites a newer epoch, `Unavailable`, `Stopped`, or `GivingWay`.
    pub(crate) fn mark_detached(&self, epoch: u64) {
        self.tx.send_if_modified(|cur| match cur {
            BundleAvailability::Serving { epoch: cur_ep, .. } if *cur_ep == epoch => {
                *cur = BundleAvailability::Idle;
                true
            }
            _ => false,
        });
    }

    /// Clears `Starting` back to `Idle` ONLY if `expected_op` is still the active start owner.
    pub(crate) fn try_clear_starting(&self, expected_op: &str) -> bool {
        let mut changed = false;
        self.tx.send_if_modified(|cur| match cur {
            BundleAvailability::Starting {
                operation: Some(op),
            } if op == expected_op => {
                *cur = BundleAvailability::Idle;
                changed = true;
                true
            }
            _ => false,
        });
        changed
    }

    /// Marks `Unavailable` ONLY if `expected_op` is still the active `Starting` owner.
    /// Never clobbers `Serving`, `Stopped`, `GivingWay`, or a newer start attempt.
    pub(crate) fn mark_unavailable_if_owner(
        &self,
        expected_op: &str,
        reason: Reason,
        detail: impl Into<Arc<str>>,
        generation: Option<String>,
        since: Timestamp,
    ) -> bool {
        let detail: Arc<str> = detail.into();
        let mut changed = false;
        self.tx.send_if_modified(|cur| match cur {
            BundleAvailability::Starting {
                operation: Some(op),
            } if op == expected_op => {
                *cur = BundleAvailability::Unavailable {
                    reason: reason.clone(),
                    detail: Arc::clone(&detail),
                    generation: generation.clone(),
                    since,
                };
                changed = true;
                true
            }
            _ => false,
        });
        changed
    }

    /// Records a start or runtime failure, fenced so a late failure from an older start
    /// (`fenced_epoch = None`) or stale epoch (`fenced_epoch = Some(old)`) can never
    /// clobber a currently `Serving` process, an explicit operator `Stopped`, or `GivingWay`.
    pub(crate) fn mark_unavailable(
        &self,
        reason: Reason,
        detail: impl Into<Arc<str>>,
        generation: Option<String>,
        since: Timestamp,
        fenced_epoch: Option<u64>,
    ) -> bool {
        let detail: Arc<str> = detail.into();
        let mut changed = false;
        self.tx.send_if_modified(|cur| match cur {
            BundleAvailability::GivingWay | BundleAvailability::Stopped => false,
            BundleAvailability::Serving { epoch, .. } => {
                if fenced_epoch.is_some_and(|e| e == *epoch) {
                    *cur = BundleAvailability::Unavailable {
                        reason: reason.clone(),
                        detail: Arc::clone(&detail),
                        generation: generation.clone(),
                        since,
                    };
                    changed = true;
                    true
                } else {
                    false
                }
            }
            BundleAvailability::Idle
            | BundleAvailability::Starting { .. }
            | BundleAvailability::Unavailable { .. } => {
                let next = BundleAvailability::Unavailable {
                    reason: reason.clone(),
                    detail: Arc::clone(&detail),
                    generation: generation.clone(),
                    since,
                };
                if *cur == next {
                    false
                } else {
                    *cur = next;
                    changed = true;
                    true
                }
            }
        });
        changed
    }

    /// Marks the session explicitly stopped by an operator (no auto-wake).
    pub(crate) fn mark_stopped(&self) {
        self.tx.send_if_modified(|cur| {
            if matches!(
                cur,
                BundleAvailability::Stopped | BundleAvailability::GivingWay
            ) {
                false
            } else {
                *cur = BundleAvailability::Stopped;
                true
            }
        });
    }

    /// Marks the session giving way, waking every waiting caller immediately.
    pub(crate) fn mark_giving_way(&self) {
        self.tx.send_if_modified(|cur| {
            if matches!(cur, BundleAvailability::GivingWay) {
                false
            } else {
                *cur = BundleAvailability::GivingWay;
                true
            }
        });
    }

    /// Resets a non-serving session (`Unavailable`, `Stopped`, `Starting`, `GivingWay`) back
    /// to `Idle` so the next call may wake it (e.g. after a verified reinstall or reload).
    pub(crate) fn mark_idle(&self) {
        self.tx.send_if_modified(|cur| match cur {
            BundleAvailability::Serving { .. } | BundleAvailability::Idle => false,
            _ => {
                *cur = BundleAvailability::Idle;
                true
            }
        });
    }

    pub(crate) fn no_process_message(&self, bundle: &str, left: Duration) -> String {
        if let Some(msg) = self.tx.borrow().immediate_refusal(bundle) {
            return msg;
        }
        format!(
            "no process of the {bundle} bundle serves within {} s",
            left.as_secs()
        )
    }

    /// Waits up to `wait` for `link_tx` to hold a link whose epoch exceeds `after`, refusing
    /// immediately on `Unavailable`/`Stopped`/`GivingWay` and bounding waiters before watch
    /// subscription. Shared by `RoleSession` and compute `Session`.
    pub(crate) async fn wait_for_link<L: Clone>(
        &self,
        link_tx: &watch::Sender<Option<L>>,
        bundle: &str,
        wait: Duration,
        after: Option<u64>,
        epoch_of: impl Fn(&L) -> u64,
        wake: impl Fn(),
    ) -> Result<L, LinkFailure> {
        if let Some(link) = link_tx
            .borrow()
            .as_ref()
            .filter(|l| after.is_none_or(|a| epoch_of(l) > a))
            .cloned()
        {
            return Ok(link);
        }
        if let Some(msg) = self.tx.borrow().immediate_refusal(bundle) {
            return Err(LinkFailure::Refused(msg));
        }
        let _waiter = self
            .acquire_waiter()
            .map_err(|waiting| LinkFailure::Busy { waiting })?;
        let mut watching = link_tx.subscribe();
        let mut avail = self.subscribe();
        let found = tokio::time::timeout(wait, async {
            loop {
                if let Some(link) = watching
                    .borrow_and_update()
                    .as_ref()
                    .filter(|l| after.is_none_or(|a| epoch_of(l) > a))
                    .cloned()
                {
                    return Ok(link);
                }
                if let Some(msg) = avail.borrow_and_update().immediate_refusal(bundle) {
                    return Err(LinkFailure::Refused(msg));
                }
                wake();
                tokio::select! {
                    r = watching.changed() => {
                        if r.is_err() {
                            return Err(LinkFailure::TimedOut);
                        }
                    }
                    r = avail.changed() => {
                        if r.is_err() {
                            return Err(LinkFailure::TimedOut);
                        }
                    }
                }
            }
        })
        .await;
        match found {
            Ok(result) => result,
            Err(_) => Err(LinkFailure::TimedOut),
        }
    }
}

/// Single awake-time budget shared across every phase of a bundle call (link wait,
/// configure, concurrency permit, stream upload, send queue, and reply).
pub(crate) struct CallBudget {
    attempt: Option<Arc<sw_kernel_types::AttemptBudget>>,
    explicit_deadline: Option<Timestamp>,
    started_awake: Duration,
    wait_cap: Duration,
    reply_cap: Option<Duration>,
    manual_clock: bool,
}

impl CallBudget {
    /// Builds a budget for a compute `Session` call.
    pub(crate) fn for_session(
        explicit_deadline: Option<Timestamp>,
        wait_cap: Duration,
        clock: &dyn sw_compute::Clock,
    ) -> Self {
        Self {
            attempt: sw_kernel_types::current_attempt_budget(),
            explicit_deadline,
            started_awake: clock.awake(),
            wait_cap,
            reply_cap: None,
            manual_clock: clock.manual(),
        }
    }

    /// Builds a budget for a `RoleSession` call, bounding pre-send waits by `wait_cap` and
    /// send/reply by `reply_cap`, both clamped by any active driver [`AttemptBudget`].
    pub(crate) fn for_role(
        wait_cap: Duration,
        reply_cap: Duration,
        clock: &dyn sw_compute::Clock,
    ) -> Self {
        Self {
            attempt: sw_kernel_types::current_attempt_budget(),
            explicit_deadline: None,
            started_awake: clock.awake(),
            wait_cap,
            reply_cap: Some(reply_cap),
            manual_clock: clock.manual(),
        }
    }

    /// Clones the live driver [`sw_kernel_types::AttemptBudget`] when present.
    pub(crate) fn attempt(&self) -> Option<Arc<sw_kernel_types::AttemptBudget>> {
        self.attempt.clone()
    }

    /// Remaining post-send reply budget for a compute `Session` call, computed purely from the
    /// live driver [`sw_kernel_types::AttemptBudget`] and any explicit call deadline — never
    /// inheriting the shorter 30-second link-wait cap (`READ_WAIT`).
    pub(crate) fn remaining_session_reply(
        &self,
        clock: &dyn sw_compute::Clock,
    ) -> Option<Duration> {
        let explicit = match self.explicit_deadline {
            Some(deadline) if !self.manual_clock => Some(
                Duration::try_from(deadline.duration_since(clock.now()))
                    .unwrap_or(Duration::ZERO)
                    .min(Duration::from_secs(600)),
            ),
            _ => None,
        };
        let attempt = self.attempt_remaining(clock);
        match (explicit, attempt) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Effective wall-clock deadline in `clock`'s frame for downstream `deps.http` flights.
    pub(crate) fn effective_deadline(&self, clock: &dyn sw_compute::Clock) -> Option<Timestamp> {
        let attempt_deadline = self.attempt_remaining(clock).and_then(|rem| {
            clock
                .now()
                .checked_add(jiff::SignedDuration::try_from(rem).unwrap_or_default())
                .ok()
        });
        match (self.explicit_deadline, attempt_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn attempt_remaining(&self, clock: &dyn sw_compute::Clock) -> Option<Duration> {
        let budget = self.attempt.as_ref()?;
        let now = budget.now().unwrap_or_else(|| clock.now());
        Some(budget.remaining_duration(now))
    }

    /// Remaining awake budget for pre-send phases (link wait, configure, permit, stream, send).
    pub(crate) fn remaining_wait(&self, clock: &dyn sw_compute::Clock) -> Duration {
        let elapsed = clock.awake().saturating_sub(self.started_awake);
        let mut left = match self.explicit_deadline {
            Some(deadline) if !self.manual_clock => {
                Duration::try_from(deadline.duration_since(clock.now()))
                    .unwrap_or(Duration::ZERO)
                    .min(Duration::from_secs(600))
            }
            _ => self.wait_cap.saturating_sub(elapsed),
        };
        if let Some(attempt_left) = self.attempt_remaining(clock) {
            left = left.min(attempt_left);
        }
        left
    }

    /// Remaining awake budget for send + reply phases, clamped by both `reply_cap` (when set,
    /// starting at `reply_started`) and any active driver [`AttemptBudget`] or explicit deadline.
    pub(crate) fn remaining_reply(
        &self,
        clock: &dyn sw_compute::Clock,
        reply_started: Duration,
    ) -> Duration {
        let mut left = match self.reply_cap {
            Some(cap) => cap.saturating_sub(clock.awake().saturating_sub(reply_started)),
            None => self.remaining_wait(clock),
        };
        if let Some(attempt_left) = self.attempt_remaining(clock) {
            left = left.min(attempt_left);
        }
        left
    }

    /// Effective total milliseconds reported in timeout diagnostics.
    pub(crate) fn reported_ms(&self) -> u128 {
        if let Some(budget) = &self.attempt {
            let attempt_ms = u128::try_from(budget.timeout().as_millis().max(0)).unwrap_or(0);
            match self.reply_cap {
                Some(cap) => attempt_ms.min(cap.as_millis()),
                None => attempt_ms,
            }
        } else {
            self.reply_cap.unwrap_or(self.wait_cap).as_millis()
        }
    }
}

/// Maps a [`LinkFailure`] into the standard [`sw_compute::ProviderError`] for `bundle`.
pub(crate) fn map_link_failure(
    failure: LinkFailure,
    bundle: &str,
    action: &sw_compute::Action,
    is_lookup_retry: bool,
    lookup_wait: Duration,
    left: Duration,
    availability: &AvailabilityCell,
) -> sw_compute::ProviderError {
    match failure {
        LinkFailure::Busy { waiting } => sw_compute::ProviderRefusal::new(
            crate::remote::BUSY,
            format!("the {bundle} bundle already has {waiting} callers waiting for a process; nothing ran"),
        )
        .action(action.clone())
        .into(),
        LinkFailure::Refused(msg) => sw_compute::ProviderRefusal::new(
            crate::remote::NOT_RUNNING,
            format!("{msg}; nothing ran"),
        )
        .action(action.clone())
        .into(),
        LinkFailure::TimedOut if is_lookup_retry => sw_compute::ProviderError::Failed {
            reason: sw_compute::reason::SW_PROVIDER_READ_FAILED,
            message: format!(
                "the {bundle} process ended during lookup and did not serve again within {} s",
                lookup_wait.as_secs()
            ),
        },
        LinkFailure::TimedOut => sw_compute::ProviderRefusal::new(
            crate::remote::NOT_RUNNING,
            format!("{}; nothing ran", availability.no_process_message(bundle, left)),
        )
        .action(action.clone())
        .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_start_failure_never_clobbers_serving_v2_and_waiters_are_bounded() {
        let cell = AvailabilityCell::new();
        assert_eq!(cell.state(), BundleAvailability::Idle);
        assert!(cell.try_begin_start(Some("op_v1".into())));
        assert!(!cell.try_begin_start(Some("op_v1_dup".into())));

        // v2 attaches and serves at epoch 2.
        cell.mark_serving(2, "sha256:v2".into());
        // Late v1 start failure (fenced_epoch = None) MUST NOT overwrite serving v2.
        let changed = cell.mark_unavailable(
            Reason::new("SW_EXTENSION_DIGEST"),
            "stale v1 digest mismatch",
            Some("sha256:v1".into()),
            Timestamp::UNIX_EPOCH,
            None,
        );
        assert!(!changed);
        assert_eq!(
            cell.state(),
            BundleAvailability::Serving {
                epoch: 2,
                generation: "sha256:v2".into(),
            }
        );

        // Stale epoch 1 detach MUST NOT detach epoch 2.
        cell.mark_detached(1);
        assert!(matches!(
            cell.state(),
            BundleAvailability::Serving { epoch: 2, .. }
        ));

        // Pre-attach waiter count is strictly bounded at MAX_LINK_WAITERS.
        let mut guards = Vec::new();
        for _ in 0..MAX_LINK_WAITERS {
            guards.push(cell.acquire_waiter().expect("under bound"));
        }
        assert_eq!(cell.waiting_count(), MAX_LINK_WAITERS);
        assert_eq!(cell.acquire_waiter().err(), Some(MAX_LINK_WAITERS));
        drop(guards);
        assert_eq!(cell.waiting_count(), 0);
    }

    #[test]
    fn owner_checked_settlement_never_clobbers_newer_start_or_stopped() {
        let cell = AvailabilityCell::new();
        assert!(cell.try_begin_start(Some("wake-1".into())));

        // Stale owner "wake-0" cannot clear or fail "wake-1".
        assert!(!cell.try_clear_starting("wake-0"));
        assert!(!cell.mark_unavailable_if_owner(
            "wake-0",
            Reason::new("SW_EXTENSION_DIGEST"),
            "stale",
            None,
            Timestamp::UNIX_EPOCH,
        ));
        assert_eq!(
            cell.state(),
            BundleAvailability::Starting {
                operation: Some("wake-1".into()),
            }
        );

        // Operator stops while "wake-1" is in flight: late failure from "wake-1" must NOT
        // overwrite Stopped.
        cell.mark_stopped();
        assert!(!cell.mark_unavailable_if_owner(
            "wake-1",
            Reason::new("SW_EXTENSION_DIGEST"),
            "late",
            None,
            Timestamp::UNIX_EPOCH,
        ));
        assert!(!cell.mark_unavailable(
            Reason::new("SW_EXTENSION_DIGEST"),
            "unfenced late",
            None,
            Timestamp::UNIX_EPOCH,
            None,
        ));
        assert_eq!(cell.state(), BundleAvailability::Stopped);
    }

    #[test]
    fn session_reply_budget_ignores_link_wait_cap_under_long_attempt() {
        let base = Timestamp::from_second(1_700_000_000).expect("ts");
        let after_20s = Timestamp::from_second(1_700_000_020).expect("ts");
        let clock = sw_compute::ManualClock::new(base);
        let attempt = sw_kernel_types::AttemptBudget::with_clock(
            base,
            jiff::SignedDuration::from_secs(90),
            Arc::new(move || after_20s),
        );
        let budget = CallBudget {
            attempt: Some(attempt),
            explicit_deadline: None,
            started_awake: Duration::ZERO,
            wait_cap: Duration::from_secs(30),
            reply_cap: None,
            manual_clock: true,
        };
        // Even after 20 s of link/configure under a 30 s link-wait cap, post-send reply gets
        // the full remaining 70 s from the 90 s attempt (not 10 s!).
        clock.advance(jiff::SignedDuration::from_secs(20));
        assert_eq!(budget.remaining_wait(&clock), Duration::from_secs(10));
        assert_eq!(
            budget.remaining_session_reply(&clock),
            Some(Duration::from_secs(70))
        );
    }
}
