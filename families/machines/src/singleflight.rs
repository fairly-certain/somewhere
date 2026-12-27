//! Runtime-agnostic async singleflight coalescer for inventory reads.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use sw_compute::InventoryQuery;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Normalized key for per-`(instance, generation, query)` singleflight coalescing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InventoryFlightKey {
    pub instance: String,
    pub generation: u64,
    pub names: Vec<String>,
    pub if_none_match: Option<String>,
}

impl InventoryFlightKey {
    pub fn of(instance: &str, query: &InventoryQuery) -> Self {
        Self::of_generation(instance, 0, query)
    }

    pub fn of_generation(instance: &str, generation: u64, query: &InventoryQuery) -> Self {
        let mut names = query.names.clone();
        names.sort();
        names.dedup();
        Self {
            instance: instance.to_owned(),
            generation,
            names,
            if_none_match: query.if_none_match.clone(),
        }
    }
}

#[derive(Debug)]
enum FlightSlot<V, E> {
    Running { wakers: Vec<Waker> },
    Done(Result<V, E>),
    Aborted,
}

#[derive(Debug)]
struct Flight<V, E> {
    id: u64,
    slot: Mutex<FlightSlot<V, E>>,
}

impl<V, E> Flight<V, E> {
    fn new(id: u64) -> Self {
        Self {
            id,
            slot: Mutex::new(FlightSlot::Running { wakers: Vec::new() }),
        }
    }

    fn complete(&self, next: FlightSlot<V, E>) {
        let wakers = match std::mem::replace(&mut *lock(&self.slot), next) {
            FlightSlot::Running { wakers } => wakers,
            FlightSlot::Done(_) | FlightSlot::Aborted => Vec::new(),
        };
        for waker in wakers {
            waker.wake();
        }
    }
}

struct LeaderGuard<'a, K: Ord + Clone, V, E> {
    table: &'a Mutex<BTreeMap<K, Arc<Flight<V, E>>>>,
    key: K,
    flight: Arc<Flight<V, E>>,
    completed: bool,
}

impl<K: Ord + Clone, V, E> Drop for LeaderGuard<'_, K, V, E> {
    fn drop(&mut self) {
        if !self.completed {
            let mut map = lock(self.table);
            if map
                .get(&self.key)
                .is_some_and(|e| Arc::ptr_eq(e, &self.flight))
            {
                map.remove(&self.key);
            }
            drop(map);
            self.flight.complete(FlightSlot::Aborted);
        }
    }
}

struct WaitFlight<V, E>(Arc<Flight<V, E>>);

impl<V: Clone, E: Clone> Future for WaitFlight<V, E> {
    type Output = Option<Result<V, E>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *lock(&self.0.slot) {
            FlightSlot::Running { wakers } => {
                wakers.push(cx.waker().clone());
                Poll::Pending
            }
            FlightSlot::Done(outcome) => Poll::Ready(Some(outcome.clone())),
            FlightSlot::Aborted => Poll::Ready(None),
        }
    }
}

/// Runtime-agnostic async singleflight coalescer sharing 1 upstream call across N callers.
#[derive(Debug)]
pub struct Singleflight<K: Ord, V, E> {
    next_id: AtomicU64,
    in_flight: Mutex<BTreeMap<K, Arc<Flight<V, E>>>>,
}

impl<K: Ord, V, E> Default for Singleflight<K, V, E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord, V, E> Singleflight<K, V, E> {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            in_flight: Mutex::new(BTreeMap::new()),
        }
    }

    pub async fn run<F, Fut>(&self, key: K, work: F) -> Result<V, E>
    where
        K: Clone,
        V: Clone,
        E: Clone,
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<V, E>>,
    {
        self.run_identified(key, work).await.map(|(_, v)| v)
    }

    /// Runs `work` coalesced by `key`, returning a stable per-flight identifier shared by the
    /// leader and all coalesced followers.
    pub async fn run_identified<F, Fut>(&self, key: K, mut work: F) -> Result<(u64, V), E>
    where
        K: Clone,
        V: Clone,
        E: Clone,
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<V, E>>,
    {
        loop {
            let entry = {
                let mut map = lock(&self.in_flight);
                if let Some(existing) = map.get(&key) {
                    Err(existing.clone())
                } else {
                    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                    let flight = Arc::new(Flight::new(id));
                    map.insert(key.clone(), flight.clone());
                    Ok(flight)
                }
            };
            match entry {
                Ok(flight) => {
                    let id = flight.id;
                    let mut guard = LeaderGuard {
                        table: &self.in_flight,
                        key: key.clone(),
                        flight: flight.clone(),
                        completed: false,
                    };
                    let outcome = work().await;
                    let mut map = lock(&self.in_flight);
                    if map.get(&key).is_some_and(|e| Arc::ptr_eq(e, &flight)) {
                        map.remove(&key);
                    }
                    drop(map);
                    guard.completed = true;
                    flight.complete(FlightSlot::Done(outcome.clone()));
                    return outcome.map(|v| (id, v));
                }
                Err(existing) => {
                    let id = existing.id;
                    if let Some(outcome) = WaitFlight(existing).await {
                        return outcome.map(|v| (id, v));
                    }
                }
            }
        }
    }
}
