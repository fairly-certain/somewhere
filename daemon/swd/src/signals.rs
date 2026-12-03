//! The daemon's signal watcher: SIGTERM and SIGINT become its own give-way, bounded by a
//! deadline and interruptible by a second signal so stuck provider effects never hang shutdown.

use std::future::Future;
use std::sync::Arc;

use jiff::SignedDuration;
use sw_compute::Clock;
use sw_core::Daemon;
use sw_kernel::{IntentKey, OperationIntent, Principal};

/// Default maximum time `swd` waits for in-flight effects to drain during a signal-triggered
/// give-way before forcing `daemon.stop()` so shutdown and socket cleanup stay bounded.
pub(crate) const DEFAULT_GIVE_WAY_DEADLINE: SignedDuration = SignedDuration::from_secs(30);

/// Environment override (in positive milliseconds) for [`DEFAULT_GIVE_WAY_DEADLINE`].
pub(crate) const GIVE_WAY_TIMEOUT_ENV: &str = "SOMEWHERE_GIVE_WAY_TIMEOUT_MS";

/// Whether the watcher waits before it runs: `forged-harness`'s world holds it, so a row can
/// signal a daemon that answers while its watcher has not run (F196), and its control socket
/// releases it.
#[cfg(feature = "harness")]
pub(crate) static HELD: std::sync::LazyLock<tokio::sync::watch::Sender<bool>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::Sender::new(false));

fn parse_give_way_deadline(raw: Option<&str>) -> SignedDuration {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|&ms| ms > 0)
        .map(SignedDuration::from_millis)
        .unwrap_or(DEFAULT_GIVE_WAY_DEADLINE)
}

pub(crate) fn give_way_deadline() -> SignedDuration {
    let raw = std::env::var(GIVE_WAY_TIMEOUT_ENV).ok();
    parse_give_way_deadline(raw.as_deref())
}

/// Drains HTTP/control servers after driver shutdown with a bounded grace period so a
/// stalled client connection cannot block socket cleanup and daemon exit.
pub(crate) async fn drain_servers(servers: &mut tokio::task::JoinSet<()>, clock: &Arc<dyn Clock>) {
    let mut deadline = std::pin::pin!(clock.sleep(SignedDuration::from_secs(2)));
    loop {
        tokio::select! {
            joined = servers.join_next() => {
                if joined.is_none() {
                    break;
                }
            }
            () = &mut deadline => {
                tracing::warn!("daemon.shutdown: server drain timed out; aborting remaining connections");
                servers.abort_all();
                while servers.join_next().await.is_some() {}
                break;
            }
        }
    }
}

struct UnixSignals {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
}

impl UnixSignals {
    async fn next(&mut self) -> Option<&'static str> {
        tokio::select! {
            res = self.term.recv() => res.map(|()| "SIGTERM"),
            res = self.int.recv() => res.map(|()| "SIGINT"),
        }
    }
}

/// Core signal-handling state machine:
/// 1. Waits for the first signal and delivers `OperationIntent::GiveWay`.
/// 2. Continues listening for a second signal AND enforces a bounded `deadline` (via `clock`)
///    both while delivering give-way and while waiting for in-flight effects to drain, calling
///    `daemon.stop()` immediately if a second signal arrives or the deadline expires.
async fn watch_signals<S, F>(
    daemon: Daemon,
    mut signals: S,
    mut next_signal: F,
    clock: Arc<dyn Clock>,
    deadline: SignedDuration,
) where
    F: for<'a> FnMut(
        &'a mut S,
    )
        -> std::pin::Pin<Box<dyn Future<Output = Option<&'static str>> + Send + 'a>>,
{
    let Some(first) = next_signal(&mut signals).await else {
        return;
    };
    let info = daemon.info().clone();
    let Ok(key) = IntentKey::new(format!("give-way-signal-{}", info.epoch.get())) else {
        daemon.stop();
        return;
    };
    tracing::info!(
        signal = first,
        deadline_ms = deadline.as_millis(),
        "daemon.signal: giving way"
    );
    let mut timer = std::pin::pin!(clock.sleep(deadline));
    let delivered = {
        let deliver = std::pin::pin!(daemon.deliver(
            info.lifetime,
            OperationIntent::GiveWay { key },
            Principal::Daemon(info.id),
        ));
        let second = next_signal(&mut signals);
        tokio::select! {
            biased;
            sig2 = second => {
                if let Some(sig2) = sig2 {
                    tracing::warn!(
                        signal = sig2,
                        "daemon.signal: second signal received during give-way; stopping immediately"
                    );
                    daemon.stop();
                    return;
                }
                false
            }
            () = &mut timer => {
                tracing::warn!(
                    deadline_ms = deadline.as_millis(),
                    "daemon.signal: give-way deadline exceeded; stopping"
                );
                daemon.stop();
                return;
            }
            res = deliver => match res {
                Ok(_) => true,
                Err(error) => {
                    tracing::error!(%error, "the signal's give-way was refused; stopping");
                    daemon.stop();
                    return;
                }
            }
        }
    };
    if !delivered {
        return;
    }
    let second = next_signal(&mut signals);
    tokio::select! {
        biased;
        sig2 = second => {
            if let Some(sig2) = sig2 {
                tracing::warn!(
                    signal = sig2,
                    "daemon.signal: second signal received during give-way; stopping immediately"
                );
                daemon.stop();
            }
        }
        () = &mut timer => {
            tracing::warn!(
                deadline_ms = deadline.as_millis(),
                "daemon.signal: give-way deadline exceeded; stopping"
            );
            daemon.stop();
        }
    }
}

/// SIGTERM and SIGINT become the daemon's own give-way: it stops admitting, finishes its
/// phases, releases its busy claims and exits cleanly. A second signal or expiry of the
/// bounded give-way deadline stops the daemon promptly so stuck effects cannot hang shutdown.
/// The handlers are installed at the call, not when the watcher it answers first runs: the
/// root calls it before either socket answers, so a signal that comes once a client sees an
/// answer waits in its stream for the watcher, never taking its default action's death (F196).
pub(crate) fn give_way_on_signal(
    daemon: Daemon,
    clock: Arc<dyn Clock>,
) -> impl Future<Output = ()> + Send + 'static {
    use tokio::signal::unix::{SignalKind, signal};
    let handlers = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    );
    let deadline = give_way_deadline();
    async move {
        #[cfg(feature = "harness")]
        let _ = HELD.subscribe().wait_for(|held| !*held).await;
        let (Ok(term), Ok(int)) = handlers else {
            tracing::error!("the signal handlers could not be installed");
            return;
        };
        let unix = UnixSignals { term, int };
        watch_signals(daemon, unix, |s| Box::pin(s.next()), clock, deadline).await;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use serde_json::json;
    use sw_compute::ManualClock;
    use sw_core::driver::{self, Open};
    use sw_core::{Composer, DriverConfig, Exit};
    use sw_kernel::policy::{Layer, Policy, Saved};
    use sw_kernel::{
        CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
        Intent, IntentKey, KernelConfig, Principal, Receipt, RngIds, SchemaDoc,
    };

    use super::*;

    fn allow_all() -> Policy {
        let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
        Policy {
            layers: vec![Layer::parse("test", yaml).expect("policy")],
            ceilings: BTreeMap::new(),
            saved: Saved::new("test", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest(r#"{"evaluator":"signals-test"}"#).expect("digest"),
        }
    }

    struct HangingEffect {
        started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: Arc<tokio::sync::Notify>,
    }

    impl Execute for HangingEffect {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            if let Some(tx) = self.started.lock().expect("lock").take() {
                let _ = tx.send(());
            }
            let release = self.release.clone();
            Box::pin(async move {
                release.notified().await;
                Ok(Receipt {
                    provider: "hang".into(),
                    native: json!({}),
                    output: serde_json::Map::new(),
                    summary: "released".into(),
                    resource_generation: None,
                })
            })
        }
    }

    async fn start_daemon_with_hanging_effect() -> (
        tempfile::TempDir,
        Arc<ManualClock>,
        Daemon,
        std::thread::JoinHandle<Exit>,
        tokio::sync::oneshot::Receiver<()>,
        Arc<tokio::sync::Notify>,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualClock::new(
            "2026-12-03T12:00:00Z".parse().expect("ts"),
        ));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let release = Arc::new(tokio::sync::Notify::new());
        let mut composer = Composer::new();
        composer.adapter("hang");
        let decl = CapabilityDecl::new(
            CapabilityName::new("hang.block.v1").expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(HangingEffect {
                started: Mutex::new(Some(started_tx)),
                release: release.clone(),
            })),
            "hang",
        );
        composer.capability(decl);
        let comp = composer.compose(1).expect("compose");
        let started = driver::open(
            &comp,
            Open {
                path: &dir.path().join("store.db"),
                policy: allow_all(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(42)),
                clock: clock.clone(),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");

        let _ = started
            .daemon
            .submit(Intent {
                principal: Principal::Person("example@mac".into()),
                delegation: None,
                parent: None,
                key: IntentKey::new("hang-1").expect("key"),
                capability: CapabilityName::new("hang.block.v1").expect("cap"),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: Default::default(),
            })
            .await
            .expect("submit");
        (
            dir,
            clock,
            started.daemon,
            started.thread,
            started_rx,
            release,
        )
    }

    #[test]
    fn parse_give_way_deadline_uses_env_override_or_30s_default() {
        assert_eq!(parse_give_way_deadline(None), DEFAULT_GIVE_WAY_DEADLINE);
        assert_eq!(parse_give_way_deadline(Some("")), DEFAULT_GIVE_WAY_DEADLINE);
        assert_eq!(
            parse_give_way_deadline(Some("0")),
            DEFAULT_GIVE_WAY_DEADLINE
        );
        assert_eq!(
            parse_give_way_deadline(Some("-500")),
            DEFAULT_GIVE_WAY_DEADLINE
        );
        assert_eq!(
            parse_give_way_deadline(Some("250")),
            SignedDuration::from_millis(250)
        );
    }

    async fn wait_for_give_way(daemon: &Daemon) {
        let lifetime = daemon.info().lifetime;
        loop {
            if let Ok(Some(op)) = daemon.operation(lifetime).await
                && op.journal.iter().any(|entry| {
                    matches!(
                        &entry.body,
                        sw_kernel::Body::Admitted(sw_kernel::Admitted::GiveWay { .. })
                    )
                })
            {
                return;
            }
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn second_signal_during_give_way_stops_daemon_with_stuck_effect() {
        let (_dir, clock, daemon, thread, started_rx, release) =
            start_daemon_with_hanging_effect().await;
        started_rx.await.expect("effect started");

        let (sig_tx, sig_rx) = tokio::sync::mpsc::channel::<&'static str>(4);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(watch_signals(
            daemon.clone(),
            sig_rx,
            |rx| Box::pin(rx.recv()),
            clock,
            DEFAULT_GIVE_WAY_DEADLINE,
        ));

        // First SIGTERM initiates give-way; the stuck effect prevents Exit::GaveWay.
        sig_tx.send("SIGTERM").await.expect("first signal");
        wait_for_give_way(&daemon).await;
        assert!(
            !thread.is_finished(),
            "driver must still be draining during first give-way"
        );

        // Second SIGTERM terminates promptly via daemon.stop() instead of being ignored.
        sig_tx.send("SIGTERM").await.expect("second signal");
        let exit = tokio::task::spawn_blocking(move || thread.join().expect("join driver"))
            .await
            .expect("join task");
        assert_eq!(exit, Exit::Stopped);

        release.notify_waiters();
        while tasks.join_next().await.is_some() {}
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bounded_give_way_deadline_stops_daemon_with_stuck_effect() {
        let (_dir, clock, daemon, thread, started_rx, release) =
            start_daemon_with_hanging_effect().await;
        started_rx.await.expect("effect started");

        let (sig_tx, sig_rx) = tokio::sync::mpsc::channel::<&'static str>(4);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(watch_signals(
            daemon.clone(),
            sig_rx,
            |rx| Box::pin(rx.recv()),
            clock.clone(),
            DEFAULT_GIVE_WAY_DEADLINE,
        ));

        // First SIGTERM initiates give-way; wait until GiveWay is recorded and timer is armed.
        sig_tx.send("SIGTERM").await.expect("first signal");
        wait_for_give_way(&daemon).await;
        clock.advance(SignedDuration::from_secs(15));
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(
            !thread.is_finished(),
            "driver must keep draining before the give-way deadline expires"
        );

        // Advancing past the 30s deadline forces daemon.stop() cleanly.
        clock.advance(SignedDuration::from_secs(16));
        let exit = tokio::task::spawn_blocking(move || thread.join().expect("join driver"))
            .await
            .expect("join task");
        assert_eq!(exit, Exit::Stopped);

        release.notify_waiters();
        while tasks.join_next().await.is_some() {}
    }
}
