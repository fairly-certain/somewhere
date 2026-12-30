//! A state file and its in-memory value, coupled so a write can never carry a stale snapshot
//! or be silently dropped.
//!
//! [`Guarded<T>`] deliberately exposes **no** `lock()` and **no** `snapshot()` accessor.
//! Every mutation runs through [`Guarded::mutate`], which holds the mutex across encoding and
//! [`durable::replace_staged`]. If replacement fails before `rename` publishes the new file,
//! in-memory state stays at the previous value. If `rename` already succeeded and only the
//! post-rename directory `fsync` failed, in-memory state advances to match the published file
//! while still returning [`GuardedError::Persist`] loudly so no later mutation clobbers it.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use crate::{StoreError, durable};

type EncodeFn<T> = fn(&T) -> Result<Vec<u8>, String>;
type DecodeFn<T> = fn(&[u8]) -> Result<T, String>;

/// Everything loading or mutating a [`Guarded`] state file can fail with.
#[derive(Debug, thiserror::Error)]
pub enum GuardedError {
    /// Reading the persisted state file failed.
    #[error("reading {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// Decoding the persisted bytes failed.
    #[error("decoding {}: {message}", path.display())]
    Decode { path: PathBuf, message: String },
    /// Encoding the candidate state failed before writing.
    #[error("encoding {}: {message}", path.display())]
    Encode { path: PathBuf, message: String },
    /// Durably replacing the state file failed.
    ///
    /// On a pre-rename failure in-memory state is left unchanged; on a post-rename directory
    /// `fsync` failure in-memory state advances to match the already-published file.
    #[error("persisting {}: {source}", path.display())]
    Persist {
        path: PathBuf,
        #[source]
        source: StoreError,
    },
}

/// A state file and its in-memory value, protected so the value cannot be written outside its
/// lock or diverge from disk when persistence fails.
pub struct Guarded<T> {
    path: PathBuf,
    state: Mutex<T>,
    encode: EncodeFn<T>,
}

impl<T: fmt::Debug> fmt::Debug for Guarded<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("Guarded")
            .field("path", &self.path)
            .field("state", &*state)
            .finish_non_exhaustive()
    }
}

impl<T> Guarded<T> {
    /// Wraps an already-loaded `initial` value backed by `path` and serialized with `encode`.
    pub fn new(path: PathBuf, initial: T, encode: EncodeFn<T>) -> Self {
        Self {
            path,
            state: Mutex::new(initial),
            encode,
        }
    }

    /// Loads `T` from `path` using `decode`, or starts from `T::default()` if the file does
    /// not yet exist. I/O or decode failures are surfaced loudly as [`GuardedError`].
    pub fn load_or_default(
        path: PathBuf,
        encode: EncodeFn<T>,
        decode: DecodeFn<T>,
    ) -> Result<Self, GuardedError>
    where
        T: Default,
    {
        let initial = match std::fs::read(&path) {
            Ok(bytes) => decode(&bytes).map_err(|message| GuardedError::Decode {
                path: path.clone(),
                message,
            })?,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => T::default(),
            Err(source) => return Err(GuardedError::Read { path, source }),
        };
        Ok(Self::new(path, initial, encode))
    }

    /// Reads the current in-memory value without persisting.
    pub fn read<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f(&*guard)
    }

    /// Applies `f` to a cloned candidate while holding the lock, encodes it, and writes it
    /// through [`durable::replace_staged`] before releasing the lock.
    ///
    /// Failures before `rename` leave in-memory state unchanged. If `rename` already published
    /// the new file and only the post-rename directory `fsync` failed, in-memory state advances
    /// to match the published file while still returning [`GuardedError::Persist`].
    #[must_use = "handle or log persistence failures loudly"]
    pub fn mutate<R>(&self, f: impl FnOnce(&mut T) -> R) -> Result<R, GuardedError>
    where
        T: Clone,
    {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut candidate = guard.clone();
        let output = f(&mut candidate);
        let bytes = (self.encode)(&candidate).map_err(|message| GuardedError::Encode {
            path: self.path.clone(),
            message,
        })?;
        match durable::replace_staged(&self.path, &bytes) {
            Ok(()) => {
                *guard = candidate;
                Ok(output)
            }
            Err(durable::ReplaceError::BeforePublish(source)) => Err(GuardedError::Persist {
                path: self.path.clone(),
                source,
            }),
            Err(durable::ReplaceError::AfterPublish(source)) => {
                // `rename` already published `candidate` on disk; align memory with disk so a
                // subsequent unrelated mutation cannot clobber the published update.
                *guard = candidate;
                Err(GuardedError::Persist {
                    path: self.path.clone(),
                    source,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn encode_map(map: &BTreeMap<String, String>) -> Result<Vec<u8>, String> {
        serde_json::to_vec_pretty(map).map_err(|e| e.to_string())
    }

    fn decode_map(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
        serde_json::from_slice(bytes).map_err(|e| e.to_string())
    }

    #[test]
    fn guarded_mutate_rolls_back_in_memory_state_on_injected_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        let guarded = Guarded::<BTreeMap<String, String>>::load_or_default(
            path.clone(),
            encode_map,
            decode_map,
        )
        .expect("load missing file as default");
        guarded
            .mutate(|m| m.insert("peer-a".to_owned(), "left".to_owned()))
            .expect("initial persist succeeds");
        assert_eq!(
            guarded.read(|m| m.get("peer-a").cloned()),
            Some("left".to_owned())
        );

        // Inject ENOSPC on the next durable::replace.
        durable::inject_next_error_under(dir.path(), std::io::ErrorKind::StorageFull);
        let err = guarded
            .mutate(|m| m.insert("peer-a".to_owned(), "right".to_owned()))
            .expect_err("ENOSPC must surface as GuardedError::Persist");
        assert!(matches!(err, GuardedError::Persist { .. }), "{err:?}");
        assert_eq!(
            guarded.read(|m| m.get("peer-a").cloned()),
            Some("left".to_owned()),
            "failed persist must leave in-memory state unchanged"
        );
        let on_disk: BTreeMap<String, String> =
            decode_map(&std::fs::read(&path).expect("read disk")).expect("decode disk");
        assert_eq!(on_disk.get("peer-a").map(String::as_str), Some("left"));

        // Inject failed fsync (EIO) on the next sync.
        durable::inject_next_sync_error_under(dir.path(), std::io::Error::from_raw_os_error(5));
        let err = guarded
            .mutate(|m| m.insert("peer-b".to_owned(), "top".to_owned()))
            .expect_err("failed fsync must surface as GuardedError::Persist");
        assert!(matches!(err, GuardedError::Persist { .. }), "{err:?}");
        assert_eq!(guarded.read(|m| m.get("peer-b").cloned()), None);

        // Subsequent normal write succeeds and persists cleanly.
        guarded
            .mutate(|m| m.insert("peer-b".to_owned(), "bottom".to_owned()))
            .expect("persist recovers after fault");
        assert_eq!(
            guarded.read(|m| m.get("peer-b").cloned()),
            Some("bottom".to_owned())
        );
    }

    #[test]
    fn guarded_mutate_aligns_memory_with_disk_on_post_rename_folder_sync_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        let guarded = Guarded::<BTreeMap<String, String>>::load_or_default(
            path.clone(),
            encode_map,
            decode_map,
        )
        .expect("load missing file as default");
        guarded
            .mutate(|m| m.insert("peer-a".to_owned(), "initial".to_owned()))
            .expect("initial persist succeeds");

        durable::inject_next_folder_sync_error_under(
            dir.path(),
            std::io::Error::from_raw_os_error(5),
        );
        let err = guarded
            .mutate(|m| m.insert("peer-a".to_owned(), "published".to_owned()))
            .expect_err("post-rename folder fsync EIO must surface loudly");
        assert!(matches!(err, GuardedError::Persist { .. }), "{err:?}");

        let on_disk: BTreeMap<String, String> =
            decode_map(&std::fs::read(&path).expect("read disk")).expect("decode disk");
        assert_eq!(on_disk.get("peer-a").map(String::as_str), Some("published"));
        assert_eq!(
            guarded.read(Clone::clone),
            on_disk,
            "in-memory state must match already-renamed disk file after folder fsync failure"
        );

        // A subsequent unrelated mutation must preserve the already-published key.
        guarded
            .mutate(|m| m.insert("peer-b".to_owned(), "second".to_owned()))
            .expect("subsequent mutation succeeds");
        let final_disk: BTreeMap<String, String> =
            decode_map(&std::fs::read(&path).expect("read final disk")).expect("decode final disk");
        assert_eq!(
            final_disk.get("peer-a").map(String::as_str),
            Some("published"),
            "subsequent unrelated mutation must not clobber already-published state"
        );
        assert_eq!(final_disk.get("peer-b").map(String::as_str), Some("second"));
        assert_eq!(guarded.read(Clone::clone), final_disk);
    }

    #[test]
    fn guarded_load_or_default_surfaces_decode_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("corrupt.json");
        std::fs::write(&path, b"{not valid json").expect("write corrupt file");
        let err =
            Guarded::<BTreeMap<String, String>>::load_or_default(path, encode_map, decode_map)
                .expect_err("corrupt file must return GuardedError::Decode");
        assert!(matches!(err, GuardedError::Decode { .. }), "{err:?}");
    }
}
