//! Serialise viewer cleanup with new offers. A delayed peer never holds the host lock.
use super::{Arc, Coordinator, Duration, ViewedScreenLink, locked};
use sw_kernel::EffectError;

pub(in crate::serve) const SCREEN_CLEANUP_TIMEOUT: Duration =
    sw_federation::seat::SEAT_STOP_TIMEOUT.saturating_add(Duration::from_secs(2));

pub(in crate::serve) fn retry_screen_cleanups(
    background: &mut tokio::task::JoinSet<()>,
    coordinator: &Arc<Coordinator>,
    stopped: &tokio::sync::watch::Receiver<bool>,
) {
    // A stalled host probe must not delay a viewer stop on another peer.
    let host = coordinator.clone();
    let mut shutdown = stopped.clone();
    background.spawn(async move {
        tokio::select! {
            _ = shutdown.wait_for(|requested| *requested) => {},
            _ = async {
                loop {
                    if (host.seat.store.is_locked_down() || !matches!(host.seat.store.hosted(), Ok(None)))
                        && let Err(error) = host.recover_host_at_boot().await
                    {
                        tracing::warn!(error=%error.message,"seat.screen: host recovery deferred");
                    }
                    host.clock.sleep(jiff::SignedDuration::from_secs(2)).await;
                }
            } => {},
        }
    });
    let coordinator = coordinator.clone();
    let mut stopped = stopped.clone();
    background.spawn(async move {
        loop {
            tokio::select! {
                _ = stopped.wait_for(|requested| *requested) => break,
                _ = async {
                    {
                        let _view_guard = coordinator.screen_view_lock.lock().await;
                        let _ = tokio::time::timeout(
                            SCREEN_CLEANUP_TIMEOUT,
                            coordinator.retry_one_screen_cleanup(),
                        ).await;
                    }
                    coordinator.clock.sleep(jiff::SignedDuration::from_secs(1)).await;
                } => {}
            }
        }
    });
}
fn same_cleanup(left: &ViewedScreenLink, right: &ViewedScreenLink) -> bool {
    left.daemon == right.daemon && left.session_id == right.session_id
}

impl Coordinator {
    pub(in crate::serve) async fn retry_one_screen_cleanup(&self) {
        let count = locked(&self.pending_screen_cleanups).len();
        for _ in 0..count {
            let link = {
                let mut queue = locked(&self.pending_screen_cleanups);
                let Some(link) = queue.first().cloned() else {
                    return;
                };
                queue.rotate_left(1);
                link
            };
            if link.daemon.trim().is_empty() || link.session_id.trim().is_empty() {
                continue;
            }
            match self.seat.store.cleanup_due(&link, self.now_s()) {
                Ok(false) => continue,
                Err(error) => {
                    tracing::warn!(error=%error.message,"seat.screen: retry state unavailable")
                }
                Ok(true) => {}
            }
            let _ = self.send_screen_stop(&link).await;
            break;
        }
    }

    pub(in crate::serve) fn enqueue_cleanup(&self, link: ViewedScreenLink) {
        let mut queue = locked(&self.pending_screen_cleanups);
        if !queue.iter().any(|entry| same_cleanup(entry, &link)) {
            queue.push(link);
        }
    }

    pub(in crate::serve) fn retire_cleanup(&self, link: &ViewedScreenLink) {
        locked(&self.pending_screen_cleanups).retain(|entry| !same_cleanup(entry, link));
    }

    pub(in crate::serve) fn acknowledge_screen_cleanup(
        &self,
        link: &ViewedScreenLink,
    ) -> Result<(), EffectError> {
        self.seat.store.clear_screen_cleanup(link)?;
        self.retire_cleanup(link);
        let mut viewed = locked(&self.active_viewed_screen);
        if viewed.as_ref().is_some_and(|entry| entry == link) {
            *viewed = None;
        }
        Ok(())
    }
}
