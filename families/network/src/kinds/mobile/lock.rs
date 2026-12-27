//! Zero-dependency safe-Rust per-guest FIFO async mutex for `MobileBindingKind`.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, PoisonError};
use std::task::{Context, Poll, Waker};

#[derive(Debug, Default)]
struct GuestLockState {
    next_ticket: u64,
    holder: Option<u64>,
    waiters: VecDeque<(u64, Option<Waker>)>,
}

/// Zero-dependency safe-Rust per-guest FIFO async mutex.
///
/// Each `std::sync::MutexGuard` is dropped before returning `Poll` or waking a waiter,
/// never held across `.await`.
#[derive(Debug, Default)]
pub(super) struct GuestLocks {
    guests: std::sync::Mutex<BTreeMap<String, Arc<std::sync::Mutex<GuestLockState>>>>,
}

impl GuestLocks {
    fn entry(&self, guest: &str) -> Arc<std::sync::Mutex<GuestLockState>> {
        let mut map = self.guests.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(map.entry(guest.to_owned()).or_default())
    }

    pub(super) async fn lock(&self, guest: &str) -> GuestLockGuard {
        let state = self.entry(guest);
        GuestLockFuture {
            state,
            ticket: None,
            queued: false,
            acquired: false,
        }
        .await
    }
}

struct GuestLockFuture {
    state: Arc<std::sync::Mutex<GuestLockState>>,
    ticket: Option<u64>,
    queued: bool,
    acquired: bool,
}

impl Future for GuestLockFuture {
    type Output = GuestLockGuard;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let mut inner = this.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = *this.ticket.get_or_insert_with(|| {
            let assigned = inner.next_ticket;
            inner.next_ticket = inner.next_ticket.wrapping_add(1);
            assigned
        });
        if inner.holder.is_none() {
            let can_acquire = match inner.waiters.front() {
                None => true,
                Some((front, _)) => *front == ticket,
            };
            if can_acquire {
                if this.queued {
                    inner.waiters.pop_front();
                }
                inner.holder = Some(ticket);
                drop(inner);
                this.queued = false;
                this.acquired = true;
                return Poll::Ready(GuestLockGuard {
                    state: Arc::clone(&this.state),
                    ticket,
                });
            }
        }
        if let Some((_, waker)) = inner.waiters.iter_mut().find(|(t, _)| *t == ticket) {
            match waker {
                Some(existing) if existing.will_wake(cx.waker()) => {}
                slot => *slot = Some(cx.waker().clone()),
            }
        } else {
            inner.waiters.push_back((ticket, Some(cx.waker().clone())));
            this.queued = true;
        }
        Poll::Pending
    }
}

impl Drop for GuestLockFuture {
    fn drop(&mut self) {
        if !self.queued || self.acquired {
            return;
        }
        let waker_to_wake = {
            let mut inner = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let pos = inner
                .waiters
                .iter()
                .position(|(t, _)| Some(*t) == self.ticket);
            let was_front = pos == Some(0);
            if let Some(i) = pos {
                inner.waiters.remove(i);
            }
            if was_front && inner.holder.is_none() {
                inner.waiters.front_mut().and_then(|(_, w)| w.take())
            } else {
                None
            }
        };
        if let Some(waker) = waker_to_wake {
            waker.wake();
        }
    }
}

pub(super) struct GuestLockGuard {
    state: Arc<std::sync::Mutex<GuestLockState>>,
    ticket: u64,
}

impl Drop for GuestLockGuard {
    fn drop(&mut self) {
        let waker_to_wake = {
            let mut inner = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if inner.holder == Some(self.ticket) {
                inner.holder = None;
            }
            inner.waiters.front_mut().and_then(|(_, w)| w.take())
        };
        if let Some(waker) = waker_to_wake {
            waker.wake();
        }
    }
}
