//! Idle-session reaper for [`MuxPool`]: closes sessions that have been idle past `self.idle`,
//! logs and tracks thread spawn failures instead of swallowing them, and uses a drop guard so
//! unexpected reaper exits never leave idle sessions stranded forever.

use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Weak};
use std::time::Duration;

use super::{MuxPool, REAP_EVERY, SlotKind, locked};

pub(super) struct ReaperHandle {
    pub(super) _stop: mpsc::Sender<()>,
    pub(super) id: u64,
}

/// Clears `pool.reaper` if a reaper thread exits unexpectedly (including panic) so later session
/// activity restarts a fresh reaper instead of leaving idle sessions open forever.
pub(super) struct ReaperExitGuard {
    pub(super) pool: Weak<MuxPool>,
    pub(super) id: u64,
}

impl Drop for ReaperExitGuard {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut reaper = locked(&pool.reaper);
        if reaper.as_ref().is_some_and(|handle| handle.id == self.id) {
            *reaper = None;
            pool.reaper_running.store(false, Ordering::Release);
        }
    }
}

impl MuxPool {
    /// Closes each session idle for [`super::IDLE`] since its last call released it. Answers how
    /// many sessions (or in-flight dials) remain active.
    pub(crate) fn reap(&self) -> usize {
        let now = self.clock.now();
        let slots: Vec<_> = self.slots().values().cloned().collect();
        let mut live = 0;
        for slot in slots {
            let Ok(mut state) = slot.state.try_lock() else {
                live += 1;
                continue;
            };
            let drop_kind = match &state.kind {
                SlotKind::Live {
                    client, idle_since, ..
                } => {
                    if state.in_use == 0
                        && Arc::strong_count(client) == 1
                        && now.duration_since(*idle_since) >= self.idle
                    {
                        std::mem::take(&mut state.kind)
                    } else {
                        live += 1;
                        SlotKind::Empty
                    }
                }
                SlotKind::Dialing { .. } => {
                    live += 1;
                    SlotKind::Empty
                }
                SlotKind::Empty | SlotKind::V1Only { .. } => SlotKind::Empty,
            };
            drop(state);
            drop(drop_kind);
        }
        live
    }

    /// Starts the reaper unless one runs. It ends when the pool is dropped or no session is
    /// left; the next session starts another.
    pub(super) fn ensure_reaper(self: &Arc<Self>) {
        let _ = self.ensure_reaper_with(REAP_EVERY, |body| {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(spawn): the pool's idle reaper; it ends within one tick of the pool's drop (its stop channel disconnects) or when no session is left, and holds the pool only weakly"
            )]
            std::thread::Builder::new()
                .name("fc-pool-reaper".into())
                .spawn(body)
                .map(|_| ())
        });
    }

    pub(super) fn ensure_reaper_with(
        self: &Arc<Self>,
        interval: Duration,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let mut reaper = locked(&self.reaper);
        if reaper.is_some() {
            self.reaper_running.store(true, Ordering::Release);
            return Ok(());
        }
        let (stop, wait) = mpsc::channel::<()>();
        let id = self.next_reaper_id.fetch_add(1, Ordering::Relaxed) + 1;
        let pool: Weak<Self> = Arc::downgrade(self);
        let spawned = spawn(Box::new(move || {
            let _exit_guard = ReaperExitGuard {
                pool: Weak::clone(&pool),
                id,
            };
            while let Err(RecvTimeoutError::Timeout) = wait.recv_timeout(interval) {
                let Some(pool) = pool.upgrade() else { break };
                if pool.reap() == 0 {
                    let mut reaper = locked(&pool.reaper);
                    if pool.reap() == 0 {
                        if reaper.as_ref().is_some_and(|handle| handle.id == id) {
                            *reaper = None;
                            pool.reaper_running.store(false, Ordering::Release);
                        }
                        break;
                    }
                }
            }
        }));
        match spawned {
            Ok(()) => {
                *reaper = Some(ReaperHandle { _stop: stop, id });
                self.reaper_running.store(true, Ordering::Release);
                Ok(())
            }
            Err(err) => {
                self.reaper_running.store(false, Ordering::Release);
                let failures = self.reaper_spawn_failures.fetch_add(1, Ordering::Relaxed) + 1;
                let _ = std::io::Write::write_fmt(
                    &mut std::io::stderr(),
                    format_args!(
                        "sw-provider-firecracker: failed to spawn mux pool idle reaper (failures={failures}): {err}; will retry on next session activity\n"
                    ),
                );
                Err(err)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn reaper_spawn_failures(&self) -> u64 {
        self.reaper_spawn_failures.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn reaper_active(&self) -> bool {
        locked(&self.reaper).is_some()
    }
}
