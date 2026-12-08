//! macOS's pre-sleep hook: IOKit's root power domain through `IORegisterForSystemPower`.
//!
//! A dedicated thread registers for system power messages, attaches the notification port to
//! its own `CFRunLoop` and runs it. `kIOMessageCanSystemSleep` is allowed at once;
//! `kIOMessageSystemWillSleep` is sent to [`super::drive`] with an ack, and the thread answers
//! `IOAllowPowerChange` only once `drive` has said its goodbye (or given up on it);
//! `kIOMessageSystemHasPoweredOn` is a wake. Declarations follow the macOS SDK's IOKit and
//! CoreFoundation headers (clean room: spec only).
#![expect(
    unsafe_code,
    reason = "macOS IOKit/CoreFoundation system power notifications require C FFI"
)]

use std::ffi::c_void;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use libc::c_long;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};

use super::{MACOS_REASON, SleepEvent, SleepSignal};

/// `kIOMessageCanSystemSleep` (`IOKit/IOMessage.h`): idle sleep may be vetoed.
pub(super) const CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
/// `kIOMessageSystemWillSleep`: the system sleeps once every client allows it.
pub(super) const SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
/// `kIOMessageSystemHasPoweredOn`: the system woke.
pub(super) const SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;

/// How long a `SystemWillSleep` callback waits on [`super::drive`]'s ack, which `drive`
/// bounds itself; this cap covers a runtime that is shutting down.
const CALLBACK_ACK_CAP: Duration = Duration::from_secs(3);

/// How long one `CFRunLoopRunInMode` pass runs before the thread checks `stopping` again.
const RUN_SLICE_SECONDS: f64 = 1.0;

/// `kCFRunLoopRunFinished`: the mode has no sources left.
const RUN_FINISHED: i32 = 1;

type IoConnect = u32;
type IoObject = u32;
type IoReturn = i32;
type NotificationPort = *mut c_void;
type CfRunLoop = *mut c_void;
type CfRunLoopSource = *mut c_void;
type CfString = *const c_void;
type InterestCallback = extern "C" fn(*mut c_void, IoObject, u32, *mut c_void);

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IORegisterForSystemPower(
        refcon: *mut c_void,
        port: *mut NotificationPort,
        callback: InterestCallback,
        notifier: *mut IoObject,
    ) -> IoConnect;
    fn IODeregisterForSystemPower(notifier: *mut IoObject) -> IoReturn;
    fn IOServiceClose(connect: IoConnect) -> IoReturn;
    fn IOAllowPowerChange(kernel_port: IoConnect, notification_id: c_long) -> IoReturn;
    fn IONotificationPortGetRunLoopSource(port: NotificationPort) -> CfRunLoopSource;
    fn IONotificationPortDestroy(port: NotificationPort);
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    #[link_name = "kCFRunLoopDefaultMode"]
    static CF_RUN_LOOP_DEFAULT_MODE: CfString;
    fn CFRunLoopGetCurrent() -> CfRunLoop;
    fn CFRunLoopAddSource(run_loop: CfRunLoop, source: CfRunLoopSource, mode: CfString);
    fn CFRunLoopRemoveSource(run_loop: CfRunLoop, source: CfRunLoopSource, mode: CfString);
    fn CFRunLoopRunInMode(mode: CfString, seconds: f64, return_after_source_handled: u8) -> i32;
    fn CFRunLoopStop(run_loop: CfRunLoop);
    fn CFRetain(cf: *const c_void) -> *const c_void;
    fn CFRelease(cf: *const c_void);
}

/// Routes one power message: `allow` answers `IOAllowPowerChange` for its notification id,
/// at once for `CanSystemSleep` and after [`super::drive`]'s ack for `SystemWillSleep`.
/// Runs on the run-loop thread, outside the runtime, so it may block on `runtime`.
pub(super) fn dispatch(
    message_type: u32,
    notification_id: c_long,
    events: &mpsc::Sender<SleepSignal>,
    runtime: &Handle,
    allow: impl FnOnce(c_long),
) {
    match message_type {
        CAN_SYSTEM_SLEEP => allow(notification_id),
        SYSTEM_WILL_SLEEP => {
            let (ack, acked) = oneshot::channel();
            let signal = SleepSignal {
                event: SleepEvent::PrepareForSleep {
                    reason: MACOS_REASON.to_owned(),
                },
                ack: Some(ack),
            };
            // A runtime that is shutting down panics here; the system still gets its answer.
            // The timeout is built inside `block_on`, where the runtime's timer is current.
            let waited = std::panic::catch_unwind(AssertUnwindSafe(|| {
                runtime.block_on(async {
                    tokio::time::timeout(CALLBACK_ACK_CAP, async {
                        events.send(signal).await.ok()?;
                        acked.await.ok()
                    })
                    .await
                })
            }));
            if !matches!(waited, Ok(Ok(Some(())))) {
                tracing::warn!("devices.presleep: letting the host sleep without a goodbye ack");
            }
            allow(notification_id);
        }
        SYSTEM_HAS_POWERED_ON => {
            let wake = SleepSignal {
                event: SleepEvent::Wake,
                ack: None,
            };
            if events.blocking_send(wake).is_err() {
                tracing::debug!("devices.presleep: nothing reads the wake");
            }
        }
        _ => {}
    }
}

/// What the run-loop thread's callback reads through `refcon`.
#[derive(Debug)]
struct Context {
    /// The root power domain's connection, set right after registration and before the
    /// run loop can deliver a message.
    root_port: AtomicU32,
    events: mpsc::Sender<SleepSignal>,
    runtime: Handle,
}

extern "C" fn on_power(
    refcon: *mut c_void,
    _service: IoObject,
    message_type: u32,
    message_argument: *mut c_void,
) {
    // Never unwind across the C frame.
    let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: refcon is the Box<Context> the run-loop thread leaked for this
        // registration; it frees it only after deregistering and leaving its run loop, the
        // only place this callback runs.
        let context = unsafe { &*refcon.cast::<Context>() };
        let root_port = context.root_port.load(Ordering::Acquire);
        // IOKit passes the notification id as the message argument.
        let notification_id = message_argument as c_long;
        dispatch(
            message_type,
            notification_id,
            &context.events,
            &context.runtime,
            |id| {
                // SAFETY: root_port is the live connection IORegisterForSystemPower returned,
                // and id is the notification id IOKit just passed.
                let status = unsafe { IOAllowPowerChange(root_port, id) };
                if status != 0 {
                    tracing::debug!(status, "devices.presleep: IOAllowPowerChange failed");
                }
            },
        );
    }));
}

/// A retained reference to the run-loop thread's `CFRunLoop`. Dropping it stops the run loop
/// for good and releases the reference, once.
#[derive(Debug)]
struct RunLoop {
    run_loop: CfRunLoop,
    stopping: Arc<AtomicBool>,
}

// SAFETY: CFRunLoopStop and CFRelease are thread-safe, and the retained reference keeps the
// run loop alive wherever the guard goes.
unsafe impl Send for RunLoop {}

impl Drop for RunLoop {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        // SAFETY: run_loop is the reference this guard retained and still holds.
        unsafe { CFRunLoopStop(self.run_loop) };
        // SAFETY: this releases the guard's own retain, exactly once, in its drop.
        unsafe { CFRelease(self.run_loop.cast_const()) };
    }
}

/// What deregistration answered, from the run-loop thread on its way out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Teardown {
    pub(super) deregistered: IoReturn,
    pub(super) closed: IoReturn,
}

/// The run-loop thread once it registered.
#[derive(Debug)]
pub(super) struct Running {
    run_loop: RunLoop,
    done: oneshot::Receiver<Teardown>,
    thread: JoinHandle<()>,
}

impl Running {
    /// Starts the run-loop thread and waits until it registered for system power messages.
    pub(super) async fn start(events: mpsc::Sender<SleepSignal>) -> Result<Self, String> {
        let context = Box::new(Context {
            root_port: AtomicU32::new(0),
            events,
            runtime: Handle::current(),
        });
        let (ready_tx, ready) = oneshot::channel();
        let (done_tx, done) = oneshot::channel();
        let thread = spawn_thread(move || serve(context, ready_tx, done_tx))
            .map_err(|e| format!("starting the power thread: {e}"))?;
        match ready.await {
            Ok(Ok(run_loop)) => Ok(Self {
                run_loop,
                done,
                thread,
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                let _ = thread.join();
                Err("the power thread ended before it registered".to_owned())
            }
        }
    }

    /// Stops the run loop, waits until the thread deregistered, and joins it.
    pub(super) async fn shutdown(self) -> Option<Teardown> {
        let Self {
            run_loop,
            done,
            thread,
        } = self;
        drop(run_loop);
        let teardown = done.await.ok();
        // The thread sent `done` as its last act, so this returns at once.
        let _ = thread.join();
        teardown
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "debt(spawn): dedicated OS thread owned by macos::monitor for CFRunLoopRun"
)]
fn spawn_thread(body: impl FnOnce() + Send + 'static) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("swd-macos-presleep".into())
        .spawn(body)
}

/// The run-loop thread: registers, hands the run loop to [`Running`], runs it until told to
/// stop, then deregisters and only then frees the callback's context.
fn serve(
    context: Box<Context>,
    ready: oneshot::Sender<Result<RunLoop, String>>,
    done: oneshot::Sender<Teardown>,
) {
    let refcon = Box::into_raw(context);
    let mut port: NotificationPort = std::ptr::null_mut();
    let mut notifier: IoObject = 0;
    // SAFETY: refcon stays valid until after deregistration below, port and notifier are
    // valid out-pointers, and on_power matches IOServiceInterestCallback.
    let root_port =
        unsafe { IORegisterForSystemPower(refcon.cast(), &mut port, on_power, &mut notifier) };
    if root_port == 0 {
        // SAFETY: registration failed, so IOKit holds no copy of refcon.
        drop(unsafe { Box::from_raw(refcon) });
        let _ = ready.send(Err("IORegisterForSystemPower refused".to_owned()));
        return;
    }
    // SAFETY: refcon is the live context leaked above; no callback can run before the run
    // loop below does.
    unsafe { &*refcon }
        .root_port
        .store(root_port, Ordering::Release);
    // SAFETY: CF_RUN_LOOP_DEFAULT_MODE is CoreFoundation's immutable constant string.
    let mode = unsafe { CF_RUN_LOOP_DEFAULT_MODE };
    // SAFETY: port is the notification port registration created; the port owns the source.
    let source = unsafe { IONotificationPortGetRunLoopSource(port) };
    // SAFETY: this thread's run loop, valid for the thread's life.
    let current = unsafe { CFRunLoopGetCurrent() };
    // SAFETY: current, source and mode are valid; the source is removed before the port goes.
    unsafe { CFRunLoopAddSource(current, source, mode) };
    let stopping = Arc::new(AtomicBool::new(false));
    // SAFETY: current is a valid CFRunLoop; the RunLoop guard releases this retain.
    let retained = unsafe { CFRetain(current.cast_const()) }.cast_mut();
    let guard = RunLoop {
        run_loop: retained,
        stopping: stopping.clone(),
    };
    // A caller that went away drops the guard it never received, which sets `stopping`.
    let _ = ready.send(Ok(guard));
    // A CFRunLoopStop that lands before a pass starts is lost, so each pass is bounded and
    // `stopping` decides.
    while !stopping.load(Ordering::Acquire) {
        // SAFETY: mode is valid and the run loop is this thread's own.
        let result = unsafe { CFRunLoopRunInMode(mode, RUN_SLICE_SECONDS, 0) };
        if result == RUN_FINISHED {
            break;
        }
    }
    // SAFETY: the source was added to this run loop in this mode above.
    unsafe { CFRunLoopRemoveSource(current, source, mode) };
    // SAFETY: notifier is the object registration returned and is deregistered once.
    let deregistered = unsafe { IODeregisterForSystemPower(&mut notifier) };
    // SAFETY: root_port is the connection registration opened, closed once.
    let closed = unsafe { IOServiceClose(root_port) };
    // SAFETY: port is the notification port registration created, destroyed once and after
    // its source left the run loop.
    unsafe { IONotificationPortDestroy(port) };
    // SAFETY: the run loop has exited and the registration is gone, so no callback can read
    // refcon again; it came from Box::into_raw above.
    drop(unsafe { Box::from_raw(refcon) });
    let _ = done.send(Teardown {
        deregistered,
        closed,
    });
}

/// Feeds IOKit's system power messages to `events` until `stop` is set. A host that refuses
/// registration simply has no hook.
pub(super) async fn monitor(events: mpsc::Sender<SleepSignal>, mut stop: watch::Receiver<bool>) {
    let running = match Running::start(events).await {
        Ok(running) => running,
        Err(error) => {
            tracing::debug!(%error, "devices.presleep: the IOKit pre-sleep hook is off");
            return;
        }
    };
    tracing::debug!("devices.presleep: registered for IOKit system power messages");
    // A dropped sender also ends the hook.
    let _ = stop.wait_for(|s| *s).await;
    match running.shutdown().await {
        Some(teardown) => tracing::debug!(
            deregistered = teardown.deregistered,
            closed = teardown.closed,
            "devices.presleep: deregistered from IOKit system power messages"
        ),
        None => tracing::debug!("devices.presleep: the power thread ended without a teardown"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOUND: Duration = Duration::from_secs(10);

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn registers_and_tears_down_cleanly() {
        let (tx, _rx) = mpsc::channel(1);
        let running = Running::start(tx)
            .await
            .expect("IORegisterForSystemPower registers");
        assert!(!running.thread.is_finished(), "the run loop is running");
        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): CFRunLoopStop wakes the OS power thread
        let teardown = tokio::time::timeout(BOUND, running.shutdown())
            .await
            .expect("the run loop stops in bound")
            .expect("the thread reports its teardown");
        assert_eq!(
            teardown,
            Teardown {
                deregistered: 0,
                closed: 0
            }
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn monitor_stops_when_told() {
        let (tx, _rx) = mpsc::channel(1);
        let (stop_tx, stop) = watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(monitor(tx, stop));
        stop_tx.send(true).expect("stop");
        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): monitor exits once stop_tx fires
        tokio::time::timeout(BOUND, tasks.join_next())
            .await
            .expect("monitor ends in bound")
            .expect("a task")
            .expect("monitor does not panic");
    }

    #[test]
    fn other_messages_neither_allow_nor_send() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let (tx, mut rx) = mpsc::channel(1);
        dispatch(0xe000_0320, 1, &tx, runtime.handle(), |_| {
            panic!("only sleep messages are allowed")
        });
        assert!(rx.try_recv().is_err());
    }
}
