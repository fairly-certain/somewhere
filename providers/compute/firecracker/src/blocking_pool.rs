//! Bounded reusable OS thread pool for synchronous guest-control Unix socket I/O.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use sw_compute::{ProviderError, reason};

/// Failure starting or completing a blocking guest-bridge task.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum BlockingError {
    #[error("could not spawn worker thread {name}: {message}")]
    SpawnFailed { name: &'static str, message: String },
    #[error("blocking worker queue is full for {name}")]
    QueueFull { name: &'static str },
    #[error("worker thread {name} panicked before producing a result")]
    Panicked { name: &'static str },
}

impl BlockingError {
    pub(crate) fn into_provider_error(self) -> ProviderError {
        ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: self.to_string(),
        }
    }
}

/// Maximum reusable OS threads kept for synchronous guest-control Unix socket I/O.
const MAX_BLOCKING_WORKERS: usize = 64;
/// Maximum queued jobs waiting for a blocking worker before failing fast.
const MAX_BLOCKING_QUEUE: usize = 256;
/// Idle worker threads exit after this duration to release stack memory after bursts.
const BLOCKING_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

type BlockingJob = Box<dyn FnOnce() + Send + 'static>;

#[derive(Default)]
struct BlockingPoolState {
    jobs: VecDeque<BlockingJob>,
    workers: usize,
    pending_spawns: usize,
    idle: usize,
}

#[derive(Default)]
struct BlockingPool {
    state: Mutex<BlockingPoolState>,
    ready: Condvar,
}

fn blocking_pool() -> &'static BlockingPool {
    static POOL: std::sync::OnceLock<BlockingPool> = std::sync::OnceLock::new();
    POOL.get_or_init(BlockingPool::default)
}

impl BlockingPool {
    fn worker_loop(&self) {
        loop {
            let next = {
                let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                st.idle += 1;
                let mut timed_out = false;
                loop {
                    if let Some(job) = st.jobs.pop_front() {
                        st.idle -= 1;
                        break Some(job);
                    }
                    if timed_out {
                        st.idle -= 1;
                        st.workers = st.workers.saturating_sub(1);
                        break None;
                    }
                    let (guard, wait) = self
                        .ready
                        .wait_timeout(st, BLOCKING_IDLE_TIMEOUT)
                        .unwrap_or_else(PoisonError::into_inner);
                    st = guard;
                    timed_out = wait.timed_out();
                }
            };
            let Some(job) = next else {
                break;
            };
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
        }
    }

    fn submit_with(
        &self,
        job: BlockingJob,
        spawn_worker: impl FnOnce() -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let need_spawn = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if st.jobs.len() >= MAX_BLOCKING_QUEUE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "blocking guest pool queue is full",
                ));
            }
            st.jobs.push_back(job);
            let total = st.workers + st.pending_spawns;
            let spawn = st.jobs.len() > st.idle + st.pending_spawns && total < MAX_BLOCKING_WORKERS;
            if spawn {
                st.pending_spawns += 1;
            }
            self.ready.notify_one();
            spawn
        };
        if need_spawn {
            match spawn_worker() {
                Ok(()) => {
                    let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    st.pending_spawns = st.pending_spawns.saturating_sub(1);
                    st.workers += 1;
                }
                Err(err) => {
                    // If at least one worker or pending spawn remains, the queued job will still
                    // be serviced; never return Err while leaving the job queued for execution.
                    // Only drain and report failure when no worker or pending spawn remains.
                    let (no_workers, drained): (bool, Vec<BlockingJob>) = {
                        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                        st.pending_spawns = st.pending_spawns.saturating_sub(1);
                        if st.workers == 0 && st.pending_spawns == 0 {
                            (true, st.jobs.drain(..).collect())
                        } else {
                            (false, Vec::new())
                        }
                    };
                    drop(drained);
                    if no_workers {
                        return Err(err);
                    }
                }
            }
        }
        Ok(())
    }

    fn submit(&self, name: &'static str, job: BlockingJob) -> std::io::Result<()>
    where
        Self: 'static,
    {
        self.submit_with(job, move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "bounded reusable worker pool capped at MAX_BLOCKING_WORKERS; offloads blocking UnixStream I/O from async runtime workers without a tokio dependency"
            )]
            std::thread::Builder::new()
                .name(name.to_owned())
                .spawn(move || {
                    blocking_pool().worker_loop();
                })
                .map(drop)
        })
    }

    #[cfg(test)]
    fn spawned_count(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.workers + st.pending_spawns
    }
}

/// Runs a blocking guest-protocol call on a shared bounded worker pool so async runtime workers
/// (such as Tokio threads in `forged`) are never parked on synchronous Unix socket I/O and
/// repeated RPCs/keystrokes reuse OS threads instead of spawning one per call.
/// Thread spawn failures, queue overflow, and worker panics always resolve the future with a
/// [`BlockingError`] instead of leaving it pending forever.
pub(crate) fn blocking<T: Send + 'static>(
    name: &'static str,
    work: impl FnOnce() -> T + Send + 'static,
) -> impl Future<Output = Result<T, BlockingError>> {
    blocking_with(name, work, |thread_name, body| {
        blocking_pool().submit(thread_name, body)
    })
}

fn blocking_with<T: Send + 'static>(
    name: &'static str,
    work: impl FnOnce() -> T + Send + 'static,
    spawn: impl FnOnce(&'static str, Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>,
) -> impl Future<Output = Result<T, BlockingError>> {
    struct State<T> {
        result: Option<Result<T, BlockingError>>,
        waker: Option<Waker>,
    }
    struct CompleteGuard<T> {
        name: &'static str,
        state: Arc<Mutex<State<T>>>,
        started: bool,
        completed: bool,
    }
    impl<T> Drop for CompleteGuard<T> {
        fn drop(&mut self) {
            if self.completed {
                return;
            }
            let err = if self.started {
                BlockingError::Panicked { name: self.name }
            } else {
                BlockingError::SpawnFailed {
                    name: self.name,
                    message: "queued worker could not start".to_owned(),
                }
            };
            let waker = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if guard.result.is_none() {
                    guard.result = Some(Err(err));
                }
                guard.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
    struct Blocking<T>(Arc<Mutex<State<T>>>);
    impl<T> Future for Blocking<T> {
        type Output = Result<T, BlockingError>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(result) = state.result.take() {
                Poll::Ready(result)
            } else {
                state.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
    let state = Arc::new(Mutex::new(State {
        result: None,
        waker: None,
    }));
    // Construct the completion guard before enqueueing so any dropped queued job fails its
    // future cleanly even if it never begins executing.
    let guard = CompleteGuard {
        name,
        state: Arc::clone(&state),
        started: false,
        completed: false,
    };
    let shared = Arc::clone(&state);
    let spawned = spawn(
        name,
        Box::new(move || {
            let mut guard = guard;
            guard.started = true;
            let value = work();
            guard.completed = true;
            let waker = {
                let mut st = shared.lock().unwrap_or_else(PoisonError::into_inner);
                st.result = Some(Ok(value));
                st.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }),
    );
    if let Err(err) = spawned {
        let mapped = if err.kind() == std::io::ErrorKind::WouldBlock {
            BlockingError::QueueFull { name }
        } else {
            BlockingError::SpawnFailed {
                name,
                message: err.to_string(),
            }
        };
        let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(
            st.result,
            None | Some(Err(BlockingError::SpawnFailed { .. }))
        ) {
            st.result = Some(Err(mapped));
        }
    }
    Blocking(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn block_on<F: Future>(future: F) -> F::Output {
        use std::task::Wake;

        struct Notify {
            woken: Mutex<bool>,
            cv: Condvar,
        }
        impl Wake for Notify {
            fn wake(self: Arc<Self>) {
                *self.woken.lock().unwrap_or_else(PoisonError::into_inner) = true;
                self.cv.notify_all();
            }
        }

        let notify = Arc::new(Notify {
            woken: Mutex::new(false),
            cv: Condvar::new(),
        });
        let waker = Waker::from(Arc::clone(&notify));
        let mut cx = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => {
                    let guard = notify.woken.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut guard = notify
                        .cv
                        .wait_while(guard, |w| !*w)
                        .unwrap_or_else(PoisonError::into_inner);
                    *guard = false;
                }
            }
        }
    }

    #[test]
    fn blocking_resolves_on_success_panic_and_spawn_failure() {
        let ok = block_on(blocking("fc-test-ok", || 42usize));
        assert_eq!(ok, Ok(42));

        let gate = Arc::new(std::sync::Barrier::new(2));
        let worker_gate = Arc::clone(&gate);
        let fut = blocking("fc-test-panic", move || -> usize {
            worker_gate.wait();
            panic!("simulated worker panic");
        });
        let releaser = std::thread::spawn(move || {
            gate.wait();
        });
        let panicked = block_on(fut);
        releaser.join().unwrap();
        assert_eq!(
            panicked,
            Err(BlockingError::Panicked {
                name: "fc-test-panic"
            })
        );

        let spawn_err = block_on(blocking_with(
            "fc-test-spawn-fail",
            || 7usize,
            |_name, _body| Err(std::io::Error::other("resource temporarily unavailable")),
        ));
        assert!(matches!(
            spawn_err,
            Err(BlockingError::SpawnFailed {
                name: "fc-test-spawn-fail",
                ..
            })
        ));

        for i in 0..20usize {
            assert_eq!(
                block_on(blocking("fc-test-reuse", move || i * 2)),
                Ok(i * 2)
            );
        }
        assert!(blocking_pool().spawned_count() <= MAX_BLOCKING_WORKERS);
    }

    #[test]
    fn concurrent_spawn_failures_drain_all_queued_jobs_and_queue_is_bounded() {
        let pool = Arc::new(BlockingPool::default());
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let submit_failing = |label: &'static str| {
            let pool = Arc::clone(&pool);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let fut = blocking_with(
                    label,
                    || 1usize,
                    |_name, job| {
                        pool.submit_with(job, || {
                            barrier.wait();
                            Err(std::io::Error::other("EAGAIN"))
                        })
                    },
                );
                block_on(fut)
            })
        };

        let h1 = submit_failing("fc-fail-1");
        let h2 = submit_failing("fc-fail-2");
        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();
        assert!(
            matches!(r1, Err(BlockingError::SpawnFailed { .. })),
            "{r1:?}"
        );
        assert!(
            matches!(r2, Err(BlockingError::SpawnFailed { .. })),
            "{r2:?}"
        );
        assert_eq!(pool.state.lock().unwrap().jobs.len(), 0);
        assert_eq!(pool.spawned_count(), 0);

        for _ in 0..MAX_BLOCKING_QUEUE {
            pool.state.lock().unwrap().jobs.push_back(Box::new(|| {}));
        }
        let overflow = block_on(blocking_with(
            "fc-overflow",
            || 1usize,
            |_name, job| pool.submit_with(job, || Ok(())),
        ));
        assert_eq!(
            overflow,
            Err(BlockingError::QueueFull {
                name: "fc-overflow"
            })
        );
    }

    #[test]
    fn burst_spawns_workers_without_serialising_behind_idle() {
        let pool = BlockingPool::default();
        let spawned = AtomicUsize::new(0);
        for _ in 0..4 {
            pool.submit_with(Box::new(|| {}), || {
                spawned.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(
            spawned.load(Ordering::Relaxed),
            4,
            "burst of 4 jobs with 0 idle workers should spawn 4 workers immediately"
        );
    }
}
