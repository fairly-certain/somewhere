//! Rebuilding an oversized store around the records worth keeping.

use std::path::Path;

use crate::{Catalogue, Contents, Store, StoreError, contents, durable, lock, sibling};

impl Store {
    /// Rewrites the store at `path` without the rows of `discard` when its file is larger than
    /// `limit` bytes, and answers its size before. Call it before opening the store.
    ///
    /// It copies the kept records into a new file and renames that over the old one, so the cost
    /// follows what is kept. Deleting the rows in place would have to visit every page they fill.
    /// An interruption at any point leaves the old store or the new one, never a mixture. A store
    /// this build does not read exactly as it is is left for the open to judge.
    pub fn rebuild_without(
        path: &Path,
        catalogue: &Catalogue,
        discard: &[&str],
        limit: u64,
    ) -> Result<Option<u64>, StoreError> {
        let before = match std::fs::metadata(path) {
            Ok(meta) => meta.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StoreError::io(path, e)),
        };
        if before <= limit {
            return Ok(None);
        }
        let _held = lock(path)?;
        if contents(path, catalogue)? != Contents::Ours {
            return Ok(None);
        }

        let fresh_path = sibling(path, ".rebuild");
        durable::remove_with_sidecars(&fresh_path)?;
        let fresh_lock = lock(&fresh_path)?;
        let mut fresh = Self::open_writer(&fresh_path, fresh_lock, true)?;
        fresh.create(catalogue)?;
        let old = path.to_string_lossy();
        fresh
            .writer
            .execute("ATTACH DATABASE ?1 AS old", [old.as_ref()])
            .map_err(|e| StoreError::sqlite(path, e))?;
        // Fold the old WAL into the old file: a WAL left beside the renamed file would belong to
        // a different database.
        let busy: i64 = fresh
            .writer
            .query_row("PRAGMA old.wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
            .map_err(|e| StoreError::sqlite(path, e))?;
        let copied = if busy == 0 {
            let copy: String = catalogue
                .records()
                .iter()
                .filter(|record| !discard.contains(&record.name))
                .map(|record| format!("INSERT INTO main.{0} SELECT * FROM old.{0};\n", record.name))
                .collect();
            fresh
                .writer
                .execute_batch(&format!("BEGIN;\n{copy}COMMIT;"))
                .map_err(|e| StoreError::sqlite(path, e))?;
            true
        } else {
            false
        };
        fresh
            .writer
            .execute_batch("DETACH DATABASE old;")
            .map_err(|e| StoreError::sqlite(path, e))?;
        // Closing the last connection checkpoints the new store's own WAL into its file.
        drop(fresh);

        let lingering = std::fs::metadata(sibling(path, "-wal")).is_ok_and(|m| m.len() > 0);
        if !copied || lingering {
            // Another process has the store open. Leave it as it is; the next open tries again.
            durable::remove_with_sidecars(&fresh_path)?;
            return Ok(None);
        }
        durable::rename(&fresh_path, path)?;
        durable::remove(&sibling(path, "-shm"))?;
        durable::remove(&sibling(&fresh_path, ".lock"))?;
        Ok(Some(before))
    }
}
