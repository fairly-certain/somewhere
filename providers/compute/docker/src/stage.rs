//! Bounded, generation-scoped staging buffer store for [`crate::file_transfer::DockerFileTransfer`].

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use sw_compute::{
    Action, ProviderError, ProviderRefusal, ResourceGeneration, StageWriteReply, reason,
    sha256_hex, transfer,
};

use crate::archive_api::MAX_DIRECT_ARCHIVE_BYTES;

/// Maximum aggregate staged bytes retained across all active uploads (16 MiB).
pub(crate) const MAX_TOTAL_STAGED_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum number of concurrent staged uploads before refusing new stages.
pub(crate) const MAX_STAGED_ENTRIES: usize = 32;
/// Inactivity expiry window for abandoned stages (10 minutes).
pub(crate) const STAGE_EXPIRY_SECS: i64 = 600;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct StageKey {
    pub(crate) machine: String,
    pub(crate) stage_id: String,
    pub(crate) path: String,
}

#[derive(Debug)]
pub(crate) struct StagedBuffer {
    pub(crate) container_id: String,
    pub(crate) generation: ResourceGeneration,
    pub(crate) updated_secs: i64,
    pub(crate) bytes: Vec<u8>,
}

/// Bounded in-memory staging map for Docker archive uploads.
#[derive(Debug, Default)]
pub(crate) struct StagedStore {
    inner: Mutex<BTreeMap<StageKey, StagedBuffer>>,
}

impl StagedStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<StageKey, StagedBuffer>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn prune_expired(guard: &mut BTreeMap<StageKey, StagedBuffer>, now_secs: i64) {
        guard.retain(|_, buf| now_secs.saturating_sub(buf.updated_secs) <= STAGE_EXPIRY_SECS);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_chunk(
        &self,
        key: StageKey,
        machine: &str,
        container_id: &str,
        current_gen: ResourceGeneration,
        now_secs: i64,
        offset: u64,
        data: &[u8],
    ) -> Result<StageWriteReply, ProviderError> {
        let mut guard = self.lock();
        Self::prune_expired(&mut guard, now_secs);
        let total_held: u64 = guard.values().map(|b| b.bytes.len() as u64).sum();

        if offset == 0 {
            if guard.contains_key(&key) {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_CONFLICT,
                    "staging slot already exists for this stage_id and destination",
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
            if guard.len() >= MAX_STAGED_ENTRIES {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_NO_SPACE,
                    "maximum concurrent Docker transfer stages reached",
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
            guard.insert(
                key.clone(),
                StagedBuffer {
                    container_id: container_id.to_owned(),
                    generation: current_gen,
                    updated_secs: now_secs,
                    bytes: Vec::new(),
                },
            );
        }

        let Some(buf) = guard.get_mut(&key) else {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_INTEGRITY,
                "missing staged upload buffer for non-zero offset",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        };
        if buf.container_id != container_id || buf.generation != current_gen {
            guard.remove(&key);
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_GENERATION_CHANGED,
                "container generation changed during staged upload",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        if buf.bytes.len() as u64 != offset {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_INTEGRITY,
                format!(
                    "staged offset {offset} does not match current length {}",
                    buf.bytes.len()
                ),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let next_len = (buf.bytes.len() as u64).saturating_add(data.len() as u64);
        let next_total = total_held.saturating_add(data.len() as u64);
        if next_len > MAX_DIRECT_ARCHIVE_BYTES || next_total > MAX_TOTAL_STAGED_BYTES {
            if offset == 0 && buf.bytes.is_empty() {
                guard.remove(&key);
            }
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_NO_SPACE,
                "Docker staged upload exceeds configured byte budget",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let chunk_sha256 = sha256_hex(data);
        buf.bytes.extend_from_slice(data);
        buf.updated_secs = now_secs;
        Ok(StageWriteReply {
            bytes_written: data.len() as u64,
            chunk_sha256,
        })
    }

    pub(crate) fn take_for_commit(
        &self,
        key: &StageKey,
        machine: &str,
        container_id: &str,
        current_gen: ResourceGeneration,
    ) -> Result<StagedBuffer, ProviderError> {
        let staged = self.lock().remove(key).ok_or_else(|| {
            ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("no staged upload found for stage {:?}", key.stage_id),
            )
            .action(Action::EXEC)
            .resource(machine)
        })?;
        if staged.container_id != container_id || staged.generation != current_gen {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_GENERATION_CHANGED,
                "container generation changed before commit",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        Ok(staged)
    }

    pub(crate) fn abort(&self, key: &StageKey) {
        self.lock().remove(key);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(stage_id: &str, path: &str) -> StageKey {
        StageKey {
            machine: "box".into(),
            stage_id: stage_id.into(),
            path: path.into(),
        }
    }

    #[test]
    fn enforces_entry_limit_expiry_and_generation_binding() {
        let store = StagedStore::default();
        let gen1 = ResourceGeneration(1);
        let gen2 = ResourceGeneration(2);

        for i in 0..MAX_STAGED_ENTRIES {
            store
                .write_chunk(
                    key(&format!("s{i}"), "a.bin"),
                    "box",
                    "cid-1",
                    gen1,
                    100,
                    0,
                    b"hi",
                )
                .expect("within limit");
        }
        let overflow = store
            .write_chunk(
                key("overflow", "a.bin"),
                "box",
                "cid-1",
                gen1,
                100,
                0,
                b"hi",
            )
            .expect_err("entry cap must refuse");
        assert_eq!(
            overflow.refusal().expect("refusal").reason,
            transfer::reason::SW_TRANSFER_NO_SPACE
        );

        // Advancing past STAGE_EXPIRY_SECS prunes abandoned entries automatically.
        store
            .write_chunk(
                key("fresh", "a.bin"),
                "box",
                "cid-1",
                gen1,
                100 + STAGE_EXPIRY_SECS + 1,
                0,
                b"ok",
            )
            .expect("expired entries pruned");
        assert_eq!(store.len(), 1);

        // Recreated container with a new generation refuses stale commit.
        let stale = store
            .take_for_commit(&key("fresh", "a.bin"), "box", "cid-2", gen2)
            .expect_err("stale generation must refuse");
        assert_eq!(
            stale.refusal().expect("refusal").reason,
            transfer::reason::SW_TRANSFER_GENERATION_CHANGED
        );

        // Duplicate offset=0 on same destination refuses with SW_TRANSFER_CONFLICT,
        // while same stage_id for a different destination stays isolated.
        store
            .write_chunk(key("dup", "one.bin"), "box", "cid-1", gen1, 2000, 0, b"1")
            .expect("first");
        let conflict = store
            .write_chunk(key("dup", "one.bin"), "box", "cid-1", gen1, 2000, 0, b"2")
            .expect_err("conflict");
        assert_eq!(
            conflict.refusal().expect("refusal").reason,
            transfer::reason::SW_TRANSFER_CONFLICT
        );
        store
            .write_chunk(key("dup", "two.bin"), "box", "cid-1", gen1, 2000, 0, b"2")
            .expect("different destination is distinct");
        store.abort(&key("dup", "one.bin"));
        store.abort(&key("dup", "two.bin"));
        assert_eq!(store.len(), 0);
    }
}
