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
        loop {
            let notified = host.seat.store.host_recovery_notify().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !host.seat.store.is_locked_down() && !host.seat.store.has_hosted() {
                tokio::select! {
                    _ = shutdown.wait_for(|requested| *requested) => break,
                    _ = notified => continue,
                }
            }
            tokio::select! {
                _ = shutdown.wait_for(|requested| *requested) => break,
                _ = async {
                    if let Err(error) = host.recover_host_at_boot().await {
                        tracing::warn!(error=%error.message,"seat.screen: host recovery deferred");
                    }
                    host.clock.sleep(jiff::SignedDuration::from_secs(2)).await;
                } => {}
            }
        }
    });
    let coordinator = coordinator.clone();
    let mut stopped = stopped.clone();
    background.spawn(async move {
        loop {
            let notified = coordinator.cleanup_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if locked(&coordinator.pending_screen_cleanups).is_empty() {
                tokio::select! {
                    _ = stopped.wait_for(|requested| *requested) => break,
                    _ = notified => continue,
                }
            }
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
        let added = {
            let mut queue = locked(&self.pending_screen_cleanups);
            if queue.iter().any(|entry| same_cleanup(entry, &link)) {
                false
            } else {
                queue.push(link);
                true
            }
        };
        if added {
            self.cleanup_notify.notify_one();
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
        locked(&self.viewed_screens).retain(|entry| entry != link);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(session_id: &str) -> ViewedScreenLink {
        ViewedScreenLink {
            daemon: "dmn_host".into(),
            node: "node-host".into(),
            session_id: session_id.into(),
            owner_client_device_id: None,
            agent_owned: true,
            generation: 1,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn enqueue_cleanup_notifies_once_per_distinct_entry() {
        let dir = tempfile::tempdir().unwrap();
        let (coord, _clock) = super::super::seat_tests::coordinator(dir.path());

        coord.enqueue_cleanup(link("s1"));
        tokio::time::timeout(Duration::from_millis(200), coord.cleanup_notify.notified())
            .await
            .expect("new cleanup notifies");

        coord.enqueue_cleanup(link("s1"));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), coord.cleanup_notify.notified())
                .await
                .is_err(),
            "duplicate cleanup must not spuriously notify"
        );

        coord.enqueue_cleanup(link("s2"));
        tokio::time::timeout(Duration::from_millis(200), coord.cleanup_notify.notified())
            .await
            .expect("distinct cleanup notifies");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_cleanup_and_recovery_loops_park_and_shut_down_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let (coord, clock) = super::super::seat_tests::coordinator(dir.path());
        let coord = Arc::new(coord);
        let mut tasks = tokio::task::JoinSet::new();
        let (stop, stopped) = tokio::sync::watch::channel(false);

        retry_screen_cleanups(&mut tasks, &coord, &stopped);
        // Let both tasks park on their Notify futures.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        // Hold SQLite writer lock and screen_view_lock while advancing the clock:
        // neither idle loop should wake, lock screen_view_lock, or touch SQLite.
        let writer = rusqlite::Connection::open(dir.path().join("swd.seat-grants.db")).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let _view_guard = coord.screen_view_lock.lock().await;
        clock.advance(jiff::SignedDuration::from_secs(60));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        drop(_view_guard);
        writer.execute_batch("ROLLBACK;").unwrap();

        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(res) = tasks.join_next().await {
                res.unwrap();
            }
        })
        .await
        .expect("both idle workers exit promptly on shutdown");
    }
}
