//! Bounded, disk-backed, single-flight archive cache for streaming Docker `download_range`
//! reads so multi-megabyte sequential and parallel downloads issue a single
//! `GET /containers/{id}/archive` request without buffering the archive in RAM.

use std::collections::BTreeMap;
use std::fs::File;
use std::future::Future;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use sw_compute::{Action, ProviderError, ProviderRefusal, ResourceGeneration, reason, transfer};

use crate::archive_api::{MAX_ARCHIVE_BYTES, PathStatHeader};
use crate::engine::{Engine, EngineError};
use crate::instance::{before, generation};
use crate::stage::TempFileGuard;
use crate::tar::{TarEntryIndex, index_single_entry_tar_file};
use crate::wire::ContainerInspect;

/// Generous header + PAX + EOF slack allowed when downloading a single-entry archive to disk.
const ARCHIVE_TAR_OVERHEAD_BYTES: u64 = 64 * 1024;

/// Maximum aggregate bytes retained across cached download archives (512 MiB).
pub(crate) const MAX_DOWNLOAD_CACHE_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum number of cached download archives retained concurrently.
pub(crate) const MAX_DOWNLOAD_CACHE_ENTRIES: usize = 8;
/// Inactivity expiry window for cached download archives (60 seconds).
pub(crate) const DOWNLOAD_CACHE_EXPIRY_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DownloadKey {
    pub(crate) container_id: String,
    pub(crate) generation: ResourceGeneration,
    pub(crate) full_path: String,
    pub(crate) size: u64,
    pub(crate) mode: u32,
    pub(crate) mtime: String,
}

#[derive(Debug)]
pub(crate) struct CachedArchive {
    guard: TempFileGuard,
    pub(crate) index: TarEntryIndex,
    pub(crate) file_len: u64,
}

impl CachedArchive {
    pub(crate) fn new(guard: TempFileGuard, index: TarEntryIndex, file_len: u64) -> Self {
        Self {
            guard,
            index,
            file_len,
        }
    }

    /// Reads `[offset, offset + len)` from the indexed regular entry inside the cached tar file.
    pub(crate) fn read_slice(&self, offset: u64, len: usize) -> Result<Vec<u8>, ProviderError> {
        let total = self.index.data_len;
        let start = offset.min(total);
        let avail = usize::try_from(total.saturating_sub(start)).unwrap_or(len);
        let want = len.min(avail);
        if want == 0 {
            return Ok(Vec::new());
        }
        // Ephemeral cache file created by `Transfer::DownloadBounded` and owned by `guard`.
        #[allow(clippy::disallowed_methods)]
        let mut file = File::open(self.guard.path()).map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("failed opening cached Docker archive: {e}"),
        })?;
        file.seek(SeekFrom::Start(self.index.data_offset + start))
            .map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("failed seeking cached Docker archive: {e}"),
            })?;
        let mut out = vec![0u8; want];
        file.read_exact(&mut out)
            .map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("failed reading cached Docker archive range: {e}"),
            })?;
        Ok(out)
    }

    /// Streams the SHA-256 hex digest of the indexed regular entry without buffering it in RAM.
    pub(crate) fn sha256_slice(&self) -> Result<String, ProviderError> {
        // Ephemeral cache file created by `Transfer::DownloadBounded` and owned by `guard`.
        #[allow(clippy::disallowed_methods)]
        let mut file = File::open(self.guard.path()).map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("failed opening cached Docker archive: {e}"),
        })?;
        crate::stage::hash_file_slice(&mut file, self.index.data_offset, self.index.data_len)
    }
}

enum SlotState {
    InFlight(Vec<Waker>),
    Ready {
        archive: Arc<CachedArchive>,
        last_used_secs: i64,
    },
    Failed(String),
}

pub(crate) struct Slot {
    state: Mutex<SlotState>,
}

impl Slot {
    fn lock(&self) -> std::sync::MutexGuard<'_, SlotState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Outcome of acquiring a single-flight slot in [`DownloadCache`].
pub(crate) enum CacheLease {
    /// Entry is already cached and ready for reading.
    Hit(Arc<CachedArchive>),
    /// Caller owns fetching the archive and publishing it via [`LeaderGuard`].
    Leader(LeaderGuard),
    /// Another concurrent caller is already fetching the same key; await its result.
    Follower(Arc<Slot>),
}

/// RAII guard for the single-flight fetch leader. Dropping without publishing marks the slot
/// failed, removes it from the cache, and wakes all waiting followers so none can hang.
#[must_use]
pub(crate) struct LeaderGuard {
    cache: Arc<DownloadCache>,
    key: DownloadKey,
    slot: Arc<Slot>,
    settled: bool,
}

impl LeaderGuard {
    pub(crate) fn publish(mut self, archive: Arc<CachedArchive>, now_secs: i64) {
        self.settled = true;
        let wakers = {
            let mut state = self.slot.lock();
            match std::mem::replace(
                &mut *state,
                SlotState::Ready {
                    archive: archive.clone(),
                    last_used_secs: now_secs,
                },
            ) {
                SlotState::InFlight(w) => w,
                other => {
                    *state = other;
                    Vec::new()
                }
            }
        };
        self.cache.evict_over_budget(now_secs, Some(&self.key));
        for w in wakers {
            w.wake();
        }
    }

    pub(crate) fn fail(mut self, message: String) {
        self.settled = true;
        self.abort_inner(message);
    }

    fn abort_inner(&self, message: String) {
        {
            let mut map = self.cache.lock();
            if let Some(existing) = map.get(&self.key)
                && Arc::ptr_eq(existing, &self.slot)
            {
                map.remove(&self.key);
            }
        }
        let wakers = {
            let mut state = self.slot.lock();
            match std::mem::replace(&mut *state, SlotState::Failed(message)) {
                SlotState::InFlight(w) => w,
                other => {
                    *state = other;
                    Vec::new()
                }
            }
        };
        for w in wakers {
            w.wake();
        }
    }
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        if !self.settled {
            self.abort_inner("Docker archive download cancelled before completion".into());
        }
    }
}

/// Future resolved when the leading single-flight fetch completes or fails.
pub(crate) struct FollowerFuture {
    slot: Arc<Slot>,
}

impl Future for FollowerFuture {
    type Output = Result<Arc<CachedArchive>, ProviderError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.slot.lock();
        match &mut *state {
            SlotState::InFlight(wakers) => {
                if !wakers.iter().any(|w| w.will_wake(cx.waker())) {
                    wakers.push(cx.waker().clone());
                }
                Poll::Pending
            }
            SlotState::Ready { archive, .. } => Poll::Ready(Ok(archive.clone())),
            SlotState::Failed(msg) => Poll::Ready(Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: msg.clone(),
            })),
        }
    }
}

impl CacheLease {
    pub(crate) fn wait_follower(slot: Arc<Slot>) -> FollowerFuture {
        FollowerFuture { slot }
    }
}

/// Bounded, generation- and mtime-keyed cache of extracted single-entry tar files.
#[derive(Default)]
pub(crate) struct DownloadCache {
    entries: Mutex<BTreeMap<DownloadKey, Arc<Slot>>>,
}

impl std::fmt::Debug for DownloadCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadCache").finish_non_exhaustive()
    }
}

impl DownloadCache {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<DownloadKey, Arc<Slot>>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn acquire(
        self: &Arc<Self>,
        key: DownloadKey,
        now_secs: i64,
        invalidate_if_no_mtime_at_start: bool,
    ) -> CacheLease {
        let mut map = self.lock();
        Self::prune_expired(&mut map, now_secs);
        if let Some(slot) = map.get(&key).cloned() {
            let mut state = slot.lock();
            match &mut *state {
                SlotState::Ready {
                    archive,
                    last_used_secs,
                } => {
                    if invalidate_if_no_mtime_at_start {
                        drop(state);
                        map.remove(&key);
                    } else {
                        *last_used_secs = now_secs;
                        return CacheLease::Hit(archive.clone());
                    }
                }
                SlotState::InFlight(_) => {
                    return CacheLease::Follower(slot.clone());
                }
                SlotState::Failed(_) => {
                    drop(state);
                    map.remove(&key);
                }
            }
        }
        let slot = Arc::new(Slot {
            state: Mutex::new(SlotState::InFlight(Vec::new())),
        });
        map.insert(key.clone(), slot.clone());
        CacheLease::Leader(LeaderGuard {
            cache: self.clone(),
            key,
            slot,
            settled: false,
        })
    }

    fn prune_expired(map: &mut BTreeMap<DownloadKey, Arc<Slot>>, now_secs: i64) {
        map.retain(|_, slot| match &*slot.lock() {
            SlotState::Ready { last_used_secs, .. } => {
                now_secs.saturating_sub(*last_used_secs) <= DOWNLOAD_CACHE_EXPIRY_SECS
            }
            SlotState::InFlight(_) => true,
            SlotState::Failed(_) => false,
        });
    }

    fn evict_over_budget(&self, now_secs: i64, keep_key: Option<&DownloadKey>) {
        let mut map = self.lock();
        Self::prune_expired(&mut map, now_secs);
        loop {
            let mut total_bytes = 0u64;
            let mut ready_count = 0usize;
            let mut oldest: Option<(i64, DownloadKey)> = None;
            for (k, slot) in map.iter() {
                if let SlotState::Ready {
                    archive,
                    last_used_secs,
                } = &*slot.lock()
                {
                    ready_count += 1;
                    total_bytes = total_bytes.saturating_add(archive.file_len);
                    if keep_key != Some(k) {
                        match &oldest {
                            Some((ts, _)) if *last_used_secs >= *ts => {}
                            _ => oldest = Some((*last_used_secs, k.clone())),
                        }
                    }
                }
            }
            if total_bytes <= MAX_DOWNLOAD_CACHE_BYTES && ready_count <= MAX_DOWNLOAD_CACHE_ENTRIES
            {
                break;
            }
            let Some((_, victim)) = oldest else {
                break;
            };
            map.remove(&victim);
        }
    }
}

pub(crate) fn ensure_regular_index(
    index: &TarEntryIndex,
    full_path: &str,
    machine: &str,
) -> Result<(), ProviderError> {
    if index.kind != sw_compute::TransferEntryKind::Regular {
        return Err(ProviderRefusal::new(
            transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("remote path {full_path:?} is not a regular file"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    Ok(())
}

/// Streams `GET /containers/{id}/archive` into a private temp file and indexes its single entry.
pub(crate) async fn fetch_archive_to_temp(
    engine: &Engine,
    container_id: &str,
    full_path: &str,
    leaf: &str,
    expected_size: u64,
    machine: &str,
    deadline: Option<Timestamp>,
) -> Result<Option<CachedArchive>, ProviderError> {
    let max_bytes = expected_size
        .next_multiple_of(512)
        .saturating_add(ARCHIVE_TAR_OVERHEAD_BYTES)
        .min(MAX_ARCHIVE_BYTES.saturating_add(ARCHIVE_TAR_OVERHEAD_BYTES));
    let guard = TempFileGuard::reserve_path("dl", full_path);
    match engine
        .get_archive_to_file(container_id, full_path, guard.path(), max_bytes, deadline)
        .await
    {
        Ok(()) => {}
        Err(EngineError::Refused { status: 404, .. }) => return Ok(None),
        Err(err) => return Err(before(&Action::EXEC, err)),
    }
    // Ephemeral file created by `Transfer::DownloadBounded` and owned by `guard`.
    #[allow(clippy::disallowed_methods)]
    let mut file = File::open(guard.path()).map_err(|e| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("failed opening downloaded Docker archive: {e}"),
    })?;
    let file_len = file
        .metadata()
        .map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("failed stating downloaded Docker archive: {e}"),
        })?
        .len();
    let index = index_single_entry_tar_file(&mut file, file_len, Some(leaf), machine)?;
    Ok(Some(CachedArchive::new(guard, index, file_len)))
}

/// Returns a cached (or single-flight coalesced) streaming archive for the given file metadata.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn acquire_cached_archive(
    cache: &Arc<DownloadCache>,
    engine: &Engine,
    container: &ContainerInspect,
    full_path: &str,
    leaf: &str,
    head_stat: &PathStatHeader,
    offset: u64,
    machine: &str,
    deadline: Option<Timestamp>,
) -> Result<Option<Arc<CachedArchive>>, ProviderError> {
    let key = DownloadKey {
        container_id: container.id.clone(),
        generation: generation(container),
        full_path: full_path.to_owned(),
        size: head_stat.size,
        mode: head_stat.mode & 0o777,
        mtime: head_stat.mtime.clone(),
    };
    let now_secs = engine.clock().now().as_second();
    let invalidate = head_stat.mtime.is_empty() && offset == 0;
    match cache.acquire(key, now_secs, invalidate) {
        CacheLease::Hit(archive) => Ok(Some(archive)),
        CacheLease::Follower(slot) => CacheLease::wait_follower(slot).await.map(Some),
        CacheLease::Leader(leader) => {
            match fetch_archive_to_temp(
                engine,
                &container.id,
                full_path,
                leaf,
                head_stat.size,
                machine,
                deadline,
            )
            .await
            {
                Ok(Some(cached)) => {
                    let shared = Arc::new(cached);
                    leader.publish(shared.clone(), now_secs);
                    Ok(Some(shared))
                }
                Ok(None) => {
                    leader.fail("remote file disappeared during Docker archive download".into());
                    Ok(None)
                }
                Err(err) => {
                    leader.fail(err.to_string());
                    Err(err)
                }
            }
        }
    }
}
