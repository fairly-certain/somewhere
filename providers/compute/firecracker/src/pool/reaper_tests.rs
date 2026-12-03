//! Tests for [`super::MuxPool`] warm-lease reuse, reaper spawn-error surfacing, and reaper exit
//! self-healing.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::SignedDuration;
use sw_guest_protocol::wire::ReadRequest;

use super::reaper::ReaperExitGuard;
use super::tests::{Behaviour, FakeDial, V2, key, pool_of, read_call, total};
use super::{IDLE, Lease, PoolError, locked};
use crate::workspace_fs::Outcome;

#[test]
fn try_lease_warm_reuses_live_session_and_respects_teardown_and_v1() {
    let dial = FakeDial::new(V2);
    let (pool, _) = pool_of(Box::new(Arc::clone(&dial)));
    let id = key("attempt-1").machine_id;
    assert!(
        pool.try_lease_warm(&id).unwrap().is_none(),
        "empty slot returns None"
    );

    // Dial once through exchange, then reuse via try_lease_warm with zero extra dials.
    assert_eq!(total(read_call(&pool, "attempt-1").unwrap()), 0);
    assert_eq!(dial.dials.load(Ordering::SeqCst), 1);
    let lease = pool
        .try_lease_warm(&id)
        .unwrap()
        .expect("live v2 session is returned without dialling");
    let reply = lease
        .client()
        .invoke(&ReadRequest::default(), Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(reply.total_bytes, 0);
    assert_eq!(dial.dials.load(Ordering::SeqCst), 1);
    drop(lease);

    // Teardown barrier refuses try_lease_warm immediately.
    let guard = pool.begin_teardown(&id);
    assert!(matches!(
        pool.try_lease_warm(&id),
        Err(PoolError::Stopping(_))
    ));
    drop(guard);
    assert!(pool.try_lease_warm(&id).unwrap().is_none());
    drop(pool);
    dial.join_guests();

    // V1Only slot never claims to be warm.
    let v1_dial = FakeDial::new(Behaviour {
        v1: true,
        hang_up_on: None,
    });
    let (v1_pool, _) = pool_of(Box::new(Arc::clone(&v1_dial)));
    assert!(matches!(
        read_call(&v1_pool, "attempt-1").unwrap(),
        Outcome::Fallback
    ));
    assert!(v1_pool.try_lease_warm(&id).unwrap().is_none());
    v1_dial.join_guests();
}

#[test]
fn reaper_spawn_failure_is_surfaced_and_reaper_self_heals_after_exit() {
    let dial = FakeDial::new(V2);
    let (pool, clock) = pool_of(Box::new(Arc::clone(&dial)));

    // 1. Spawn failure surfaces the error, increments failure counter, and leaves reaper inactive.
    let err = pool
        .ensure_reaper_with(Duration::from_millis(10), |_body| {
            Err(std::io::Error::other("EAGAIN"))
        })
        .expect_err("spawn failure must be surfaced");
    assert!(err.to_string().contains("EAGAIN"), "{err}");
    assert_eq!(pool.reaper_spawn_failures(), 1);
    assert!(!pool.reaper_active());

    // 2. When a live session exists and the reaper is not running (e.g. after a transient spawn
    //    failure or reaper exit), releasing a warm lease restarts the reaper so the idle session
    //    cannot stay open forever.
    let lease = match pool
        .lease(&key("attempt-1"), "dev", Duration::from_secs(5))
        .expect("lease")
    {
        Lease::V2(lease) => lease,
        Lease::V1Only => panic!("expected v2"),
    };
    assert!(pool.reaper_active());
    // Simulate reaper exit while lease is still held (e.g. race or panic clearing the slot).
    {
        let mut reaper = locked(&pool.reaper);
        *reaper = None;
        pool.reaper_running.store(false, Ordering::Release);
    }
    assert!(!pool.reaper_active());
    // Dropping the last active lease transitions the session to idle and restarts the reaper.
    drop(lease);
    assert!(
        pool.reaper_active(),
        "releasing the last lease must restart the reaper if none is running"
    );

    // 3. ReaperExitGuard clears reaper state on unexpected exit (e.g. panic) and a subsequent
    //    warm lease self-heals by starting a fresh reaper.
    let guard_id = {
        let reaper = locked(&pool.reaper);
        reaper.as_ref().expect("reaper handle").id
    };
    drop(ReaperExitGuard {
        pool: Arc::downgrade(&pool),
        id: guard_id,
    });
    assert!(
        !pool.reaper_active(),
        "ReaperExitGuard drop must clear stale reaper state"
    );
    let warm = pool
        .try_lease_warm(&key("attempt-1").machine_id)
        .expect("warm lease")
        .expect("session still live");
    assert!(
        pool.reaper_active(),
        "warm lease must restart reaper if prior reaper exited"
    );
    drop(warm);

    // Advance clock past idle and let a fast-interval reaper exit cleanly once idle sessions reap.
    {
        let mut reaper = locked(&pool.reaper);
        *reaper = None;
        pool.reaper_running.store(false, Ordering::Release);
    }
    let exit_handle = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&exit_handle);
    clock.advance(IDLE + SignedDuration::from_secs(1));
    pool.ensure_reaper_with(Duration::from_millis(1), move |body| {
        let join = std::thread::spawn(body);
        *locked(&slot) = Some(join);
        Ok(())
    })
    .expect("spawn fast reaper");
    if let Some(join) = locked(&exit_handle).take() {
        join.join().unwrap();
    }
    assert_eq!(pool.live(), 0, "reaper closed idle session");
    assert!(!pool.reaper_active(), "reaper cleared state on clean exit");
    drop(pool);
    dial.join_guests();
}
