//! The daemon's signal watcher: SIGTERM and SIGINT become its own give-way.

use sw_core::Daemon;
use sw_kernel::{IntentKey, OperationIntent, Principal};

/// Whether the watcher waits before it runs: `forged-harness`'s world holds it, so a row can
/// signal a daemon that answers while its watcher has not run (F196), and its control socket
/// releases it.
#[cfg(feature = "harness")]
pub(crate) static HELD: std::sync::LazyLock<tokio::sync::watch::Sender<bool>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::Sender::new(false));

/// SIGTERM and SIGINT become the daemon's own give-way: it stops admitting, finishes its
/// phases, releases its busy claims and exits cleanly. The handlers are installed at the call,
/// not when the watcher it answers first runs: the root calls it before either socket answers,
/// so a signal that comes once a client sees an answer waits in its stream for the watcher,
/// never taking its default action's death (F196).
pub(crate) fn give_way_on_signal(daemon: Daemon) -> impl Future<Output = ()> + Send + 'static {
    use tokio::signal::unix::{SignalKind, signal};
    let handlers = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    );
    async move {
        #[cfg(feature = "harness")]
        let _ = HELD.subscribe().wait_for(|held| !*held).await;
        let (Ok(mut term), Ok(mut int)) = handlers else {
            tracing::error!("the signal handlers could not be installed");
            return;
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        let info = daemon.info().clone();
        let key = IntentKey::new(format!("give-way-signal-{}", info.epoch.get()));
        let Ok(key) = key else {
            return;
        };
        tracing::info!("daemon.signal: giving way");
        if let Err(error) = daemon
            .deliver(
                info.lifetime,
                OperationIntent::GiveWay { key },
                Principal::Daemon(info.id),
            )
            .await
        {
            tracing::error!(%error, "the signal's give-way was refused; stopping");
            daemon.stop();
        }
    }
}
