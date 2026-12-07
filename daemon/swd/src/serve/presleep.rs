//! Best-effort OS pre-sleep hook (W3-07 Track B.2, the `swd` half).
//!
//! When the host is about to suspend the daemon says a pre-sleep goodbye to every enrolled
//! peer ([`Federation::broadcast_presleep_goodbye`]); when it resumes it says it woke
//! ([`Federation::notify_wake`]). On Linux the events come from logind's
//! `org.freedesktop.login1.Manager.PrepareForSleep` signal, read through
//! `busctl --system monitor`; a host without `busctl` or a system bus simply has no hook. On
//! macOS they come from IOKit's `IORegisterForSystemPower` on a dedicated run-loop thread
//! (`presleep_macos.rs`), which holds the system's sleep until the goodbye is out or
//! [`PRESLEEP_ACK_TIMEOUT`] passes.
#![cfg_attr(
    not(any(target_os = "linux", target_os = "macos", test)),
    expect(dead_code, reason = "the pre-sleep hook runs on Linux and macOS only")
)]

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sw_federation::Federation;
use tokio::sync::{mpsc, oneshot, watch};

/// The reason a logind-driven goodbye carries.
#[cfg_attr(
    not(any(target_os = "linux", test)),
    expect(dead_code, reason = "the logind monitor runs on Linux only")
)]
pub(super) const LOGIN1_REASON: &str = "login1_prepare_for_sleep";

/// The reason an IOKit-driven goodbye carries.
#[cfg_attr(
    not(any(target_os = "macos", test)),
    expect(dead_code, reason = "the IOKit monitor runs on macOS only")
)]
pub(super) const MACOS_REASON: &str = "macos_system_will_sleep";

/// How long [`drive`] lets a pre-sleep goodbye run before it acknowledges the transition
/// anyway: the host's sleep waits on the acknowledgement.
const PRESLEEP_ACK_TIMEOUT: Duration = Duration::from_millis(2500);

/// One host power transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SleepEvent {
    PrepareForSleep { reason: String },
    Wake,
}

#[cfg_attr(
    not(any(target_os = "linux", test)),
    expect(dead_code, reason = "the logind parser runs on Linux only")
)]
impl SleepEvent {
    fn of(sleeping: bool) -> Self {
        if sleeping {
            Self::PrepareForSleep {
                reason: LOGIN1_REASON.to_owned(),
            }
        } else {
            Self::Wake
        }
    }
}

/// A [`SleepEvent`] and, when the source holds the transition until the daemon has
/// answered it, the sender [`drive`] completes once it has.
#[derive(Debug)]
pub(super) struct SleepSignal {
    pub(super) event: SleepEvent,
    pub(super) ack: Option<oneshot::Sender<()>>,
}

/// Says goodbye or wakes for each event until `stop` is set or the events end. A signal's
/// `ack` completes only after its goodbye finished or [`PRESLEEP_ACK_TIMEOUT`] passed.
pub(super) async fn drive(
    federation: Arc<Federation>,
    mut events: mpsc::Receiver<SleepSignal>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let signal = tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            signal = events.recv() => signal,
        };
        let Some(SleepSignal { event, ack }) = signal else {
            return;
        };
        match event {
            SleepEvent::PrepareForSleep { reason } => {
                let goodbye = tokio::time::timeout(
                    PRESLEEP_ACK_TIMEOUT,
                    federation.broadcast_presleep_goodbye(Some(&reason)),
                );
                let outcome = tokio::select! {
                    _ = stop.wait_for(|s| *s) => None,
                    outcome = goodbye => Some(outcome),
                };
                match outcome {
                    Some(Ok(report)) => tracing::info!(
                        reason,
                        peers_notified = report.peers_notified,
                        peers_failed = report.peers_failed,
                        epoch = report.epoch,
                        "devices.presleep: said a pre-sleep goodbye"
                    ),
                    Some(Err(_)) => tracing::warn!(
                        reason,
                        timeout_ms = PRESLEEP_ACK_TIMEOUT.as_millis(),
                        "devices.presleep: the pre-sleep goodbye timed out; letting the host sleep"
                    ),
                    None => {
                        // Stopping: let the host sleep rather than hold it.
                        acknowledge(ack);
                        return;
                    }
                }
                acknowledge(ack);
            }
            SleepEvent::Wake => {
                let report = federation.notify_wake().await;
                tracing::info!(
                    peers_notified = report.peers_notified,
                    peers_failed = report.peers_failed,
                    epoch = report.epoch,
                    "devices.presleep: said it woke"
                );
                acknowledge(ack);
            }
        }
    }
}

fn acknowledge(ack: Option<oneshot::Sender<()>>) {
    if let Some(ack) = ack {
        // The source may have stopped waiting; the transition goes ahead either way.
        let _ = ack.send(());
    }
}

/// One `busctl --system monitor --json=short` line: a `PrepareForSleep` signal's event, or
/// none for anything else (including `dbus-monitor` text, which [`Login1Parser`] reads).
#[cfg_attr(
    not(any(target_os = "linux", test)),
    expect(dead_code, reason = "the logind parser runs on Linux only")
)]
pub(super) fn parse_login1_prepare_for_sleep_line(line: &str) -> Option<SleepEvent> {
    let msg: Value = serde_json::from_str(line.trim()).ok()?;
    if msg.get("member").and_then(Value::as_str) != Some("PrepareForSleep") {
        return None;
    }
    if let Some(iface) = msg.get("interface").and_then(Value::as_str)
        && iface != "org.freedesktop.login1.Manager"
    {
        return None;
    }
    let data = msg.get("payload")?.get("data")?;
    let sleeping = match data {
        Value::Array(items) => items.first()?.as_bool()?,
        other => other.as_bool()?,
    };
    Some(SleepEvent::of(sleeping))
}

/// Reads either monitor's output a line at a time: `busctl` JSON lines directly, and
/// `dbus-monitor` text as a `PrepareForSleep` signal header followed by its `boolean` line.
#[derive(Debug, Default)]
#[cfg_attr(
    not(any(target_os = "linux", test)),
    expect(dead_code, reason = "the logind parser runs on Linux only")
)]
pub(super) struct Login1Parser {
    awaiting_flag: bool,
}

#[cfg_attr(
    not(any(target_os = "linux", test)),
    expect(dead_code, reason = "the logind parser runs on Linux only")
)]
impl Login1Parser {
    pub(super) fn feed(&mut self, line: &str) -> Option<SleepEvent> {
        let trimmed = line.trim();
        if trimmed.starts_with('{') {
            self.awaiting_flag = false;
            return parse_login1_prepare_for_sleep_line(trimmed);
        }
        if trimmed.starts_with("signal ")
            || trimmed.starts_with("method ")
            || trimmed.starts_with("error ")
        {
            self.awaiting_flag = trimmed.starts_with("signal ")
                && trimmed.contains("member=PrepareForSleep")
                && trimmed.contains("interface=org.freedesktop.login1.Manager");
            return None;
        }
        if !self.awaiting_flag {
            return None;
        }
        self.awaiting_flag = false;
        match trimmed {
            "boolean true" => Some(SleepEvent::of(true)),
            "boolean false" => Some(SleepEvent::of(false)),
            _ => None,
        }
    }
}

/// Starts the host's pre-sleep hook in `tasks`: [`drive`] and the platform's monitor (logind
/// on Linux, IOKit on macOS); elsewhere nothing.
pub(in crate::serve) fn spawn(
    tasks: &mut tokio::task::JoinSet<()>,
    federation: Arc<Federation>,
    stop: watch::Receiver<bool>,
) {
    #[cfg(target_os = "linux")]
    {
        let (tx, rx) = mpsc::channel(8);
        tasks.spawn(drive(federation, rx, stop.clone()));
        tasks.spawn(linux::monitor(tx, stop));
    }
    #[cfg(target_os = "macos")]
    {
        let (tx, rx) = mpsc::channel(8);
        tasks.spawn(drive(federation, rx, stop.clone()));
        tasks.spawn(macos::monitor(tx, stop));
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (tasks, federation, stop);
    }
}

#[cfg(target_os = "macos")]
#[path = "presleep_macos.rs"]
mod macos;

#[cfg(target_os = "linux")]
mod linux {
    use std::process::Stdio;

    use tokio::io::{AsyncBufReadExt as _, BufReader};
    use tokio::sync::{mpsc, watch};

    use super::{Login1Parser, SleepSignal};

    const MATCH: &str =
        "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'";

    #[expect(
        clippy::disallowed_methods,
        reason = "debt(process): best-effort login1 PrepareForSleep D-Bus monitor"
    )]
    fn command() -> tokio::process::Command {
        let mut command = tokio::process::Command::new("busctl");
        command
            .args(["--system", "monitor", "--json=short", "--match", MATCH])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        command
    }

    /// Feeds logind's `PrepareForSleep` signals to `events` until `stop` is set, `busctl`
    /// exits, or nothing reads the events. Absent `busctl` or system bus is not an error.
    pub(super) async fn monitor(
        events: mpsc::Sender<SleepSignal>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut cmd = command();
        let mut child = match crate::spawn_tokio(&mut cmd) {
            Ok(child) => child,
            Err(error) => {
                tracing::debug!(%error, "devices.presleep: no busctl; the logind pre-sleep hook is off");
                return;
            }
        };
        let Some(stdout) = child.stdout.take() else {
            return;
        };
        let mut lines = BufReader::new(stdout).lines();
        let mut parser = Login1Parser::default();
        loop {
            let line = tokio::select! {
                _ = stop.wait_for(|s| *s) => break,
                line = lines.next_line() => line,
            };
            match line {
                Ok(Some(line)) => {
                    if let Some(event) = parser.feed(&line)
                        && events.send(SleepSignal { event, ack: None }).await.is_err()
                    {
                        break;
                    }
                }
                Ok(None) | Err(_) => {
                    tracing::debug!(
                        "devices.presleep: busctl monitor ended; the logind pre-sleep hook is off"
                    );
                    break;
                }
            }
        }
        // `kill_on_drop` ends the monitor with `child`.
        drop(child);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUSCTL_SLEEP: &str = r#"{"type":"signal","endian":"l","flags":1,"version":1,"cookie":1234,"timestamp-realtime":1700000000000000,"sender":":1.3","path":"/org/freedesktop/login1","interface":"org.freedesktop.login1.Manager","member":"PrepareForSleep","payload":{"type":"b","data":[true]}}"#;
    const BUSCTL_WAKE: &str = r#"{"type":"signal","sender":":1.3","path":"/org/freedesktop/login1","interface":"org.freedesktop.login1.Manager","member":"PrepareForSleep","payload":{"type":"b","data":[false]}}"#;

    fn sleep() -> SleepEvent {
        SleepEvent::PrepareForSleep {
            reason: LOGIN1_REASON.to_owned(),
        }
    }

    #[test]
    fn busctl_json_lines_parse_sleep_and_wake() {
        assert_eq!(
            parse_login1_prepare_for_sleep_line(BUSCTL_SLEEP),
            Some(sleep())
        );
        assert_eq!(
            parse_login1_prepare_for_sleep_line(BUSCTL_WAKE),
            Some(SleepEvent::Wake)
        );
        for unrelated in [
            "",
            "not json",
            r#"{"type":"signal","member":"PrepareForShutdown","payload":{"type":"b","data":[true]}}"#,
            r#"{"type":"signal","interface":"org.example.Other","member":"PrepareForSleep","payload":{"data":[true]}}"#,
            r#"{"type":"signal","member":"PrepareForSleep","payload":{"type":"s","data":["yes"]}}"#,
            r#"{"type":"signal","member":"PrepareForSleep"}"#,
            "signal time=1.0 sender=:1.3 -> destination=(null destination) serial=9 path=/org/freedesktop/login1; interface=org.freedesktop.login1.Manager; member=PrepareForSleep",
        ] {
            assert_eq!(
                parse_login1_prepare_for_sleep_line(unrelated),
                None,
                "{unrelated}"
            );
        }
    }

    #[test]
    fn dbus_monitor_text_parses_with_its_header() {
        let header = "signal time=1700000000.1 sender=:1.3 -> destination=(null destination) serial=1062 path=/org/freedesktop/login1; interface=org.freedesktop.login1.Manager; member=PrepareForSleep";
        let other = "signal time=1700000000.2 sender=:1.3 -> destination=(null destination) serial=1063 path=/org/freedesktop/login1; interface=org.freedesktop.login1.Manager; member=PrepareForShutdown";
        let mut parser = Login1Parser::default();
        assert_eq!(parser.feed(header), None);
        assert_eq!(parser.feed("   boolean true"), Some(sleep()));
        // A bare boolean without its header is not an event.
        assert_eq!(parser.feed("   boolean false"), None);
        assert_eq!(parser.feed(header), None);
        assert_eq!(parser.feed("   boolean false"), Some(SleepEvent::Wake));
        assert_eq!(parser.feed(other), None);
        assert_eq!(parser.feed("   boolean true"), None);
        // busctl JSON lines go through the same parser.
        assert_eq!(parser.feed(BUSCTL_SLEEP), Some(sleep()));
        assert_eq!(parser.feed(BUSCTL_WAKE), Some(SleepEvent::Wake));
    }

    fn federation() -> (Arc<Federation>, String) {
        let fed = Arc::new(Federation::new(
            sw_core::Composer::new().daemon(),
            None,
            sw_federation::Listener::off(),
            None,
            Vec::new(),
        ));
        let at: jiff::Timestamp = "2026-11-20T12:00:00Z".parse().expect("ts");
        let id = sw_kernel::DaemonId::from_parts(at, 7);
        fed.set_standalone_identity(id, at);
        (fed, id.to_string())
    }

    async fn run(fed: &Arc<Federation>, events: Vec<SleepEvent>) {
        let (tx, rx) = mpsc::channel(4);
        let (_stop_tx, stop) = watch::channel(false);
        for event in events {
            tx.send(SleepSignal { event, ack: None })
                .await
                .expect("send");
        }
        drop(tx);
        drive(fed.clone(), rx, stop).await;
    }

    #[tokio::test]
    async fn drive_marks_draining_on_sleep_and_clears_it_on_wake() {
        let (fed, own) = federation();
        assert!(!fed.is_draining());

        run(&fed, vec![sleep()]).await;
        assert!(fed.is_draining());
        let entry = fed
            .crdt_state(&sw_federation::presleep::lifecycle_key(&own))
            .expect("the draining delta is in the CRDT");
        assert_eq!(entry.state, sw_federation::presleep::STATE_DRAINING);
        assert_eq!(entry.provider_generation, fed.own_epoch());

        run(&fed, vec![SleepEvent::Wake]).await;
        assert!(!fed.is_draining());
        let entry = fed
            .crdt_state(&sw_federation::presleep::lifecycle_key(&own))
            .expect("the wake delta is in the CRDT");
        assert_eq!(entry.state, sw_federation::presleep::STATE_ACTIVE);
    }

    fn draining_state(fed: &Federation, own: &str) -> Option<String> {
        fed.crdt_state(&sw_federation::presleep::lifecycle_key(own))
            .map(|entry| entry.state)
    }

    #[tokio::test]
    async fn drive_acks_only_after_the_goodbye_marked_draining() {
        let (fed, own) = federation();
        let (tx, rx) = mpsc::channel(4);
        let (_stop_tx, stop) = watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(drive(fed.clone(), rx, stop));

        let (ack, acked) = oneshot::channel();
        tx.send(SleepSignal {
            event: SleepEvent::PrepareForSleep {
                reason: MACOS_REASON.to_owned(),
            },
            ack: Some(ack),
        })
        .await
        .expect("send");
        acked.await.expect("drive acks the goodbye");
        assert!(fed.is_draining());
        assert_eq!(
            draining_state(&fed, &own).as_deref(),
            Some(sw_federation::presleep::STATE_DRAINING)
        );

        let (ack, acked) = oneshot::channel();
        tx.send(SleepSignal {
            event: SleepEvent::Wake,
            ack: Some(ack),
        })
        .await
        .expect("send");
        acked.await.expect("drive acks the wake");
        assert!(!fed.is_draining());
        drop(tx);
        tasks.join_next().await.expect("drive").expect("no panic");
    }

    #[tokio::test]
    async fn drive_acks_a_pending_goodbye_when_stopped() {
        let (fed, _) = federation();
        let (tx, rx) = mpsc::channel(1);
        let (stop_tx, stop) = watch::channel(false);
        stop_tx.send(true).expect("stop");
        let (ack, acked) = oneshot::channel();
        tx.send(SleepSignal {
            event: SleepEvent::PrepareForSleep {
                reason: MACOS_REASON.to_owned(),
            },
            ack: Some(ack),
        })
        .await
        .expect("send");
        drive(fed, rx, stop).await;
        // Stopped before the goodbye: the source still hears back (sent or dropped).
        let _ = acked.await;
    }

    /// The IOKit callback's routing: `CanSystemSleep` is allowed at once, `SystemWillSleep`
    /// only once `drive` marked the federation draining, and `HasPoweredOn` wakes it.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_dispatch_allows_sleep_only_after_draining() {
        use std::sync::Mutex;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let (fed, own) = federation();
        let (tx, rx) = mpsc::channel(8);
        let (_stop_tx, stop) = watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        {
            let _entered = runtime.enter();
            tasks.spawn(drive(fed.clone(), rx, stop));
        }
        let allowed = Mutex::new(Vec::new());
        let record = |id| {
            allowed
                .lock()
                .expect("lock")
                .push((id, fed.is_draining(), draining_state(&fed, &own)));
        };

        macos::dispatch(macos::CAN_SYSTEM_SLEEP, 7, &tx, runtime.handle(), record);
        assert_eq!(*allowed.lock().expect("lock"), vec![(7, false, None)]);

        macos::dispatch(macos::SYSTEM_WILL_SLEEP, 8, &tx, runtime.handle(), record);
        assert_eq!(
            allowed.lock().expect("lock").last(),
            Some(&(
                8,
                true,
                Some(sw_federation::presleep::STATE_DRAINING.to_owned())
            )),
            "IOAllowPowerChange comes after the draining goodbye"
        );

        macos::dispatch(
            macos::SYSTEM_HAS_POWERED_ON,
            9,
            &tx,
            runtime.handle(),
            |_| panic!("a wake needs no IOAllowPowerChange"),
        );
        drop(tx);
        runtime
            .block_on(tasks.join_next())
            .expect("drive")
            .expect("no panic");
        assert!(!fed.is_draining());
        assert_eq!(allowed.lock().expect("lock").len(), 2);
    }

    #[tokio::test]
    async fn drive_stops_when_told() {
        let (fed, _) = federation();
        let (_tx, rx) = mpsc::channel::<SleepSignal>(1);
        let (stop_tx, stop) = watch::channel(false);
        stop_tx.send(true).expect("stop");
        drive(fed.clone(), rx, stop).await;
        assert!(!fed.is_draining());
    }
}
